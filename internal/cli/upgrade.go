package cli

import (
	"bufio"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/git-johnson/suture/internal/apt"
	"github.com/git-johnson/suture/internal/model"
	"github.com/git-johnson/suture/internal/plan"
	"github.com/git-johnson/suture/internal/render"
)

func newUpgradeCmd(app *App) *cobra.Command {
	var (
		cves          []string
		advisories    []string
		minSeverity   string
		dryRun        bool
		yes           bool
		useLatest     bool
		allowRemovals bool
	)

	cmd := &cobra.Command{
		Use:   "upgrade",
		Short: "Plan and apply targeted security upgrades via apt-get",
		RunE: func(cmd *cobra.Command, args []string) error {
			var parsedSev model.Severity
			if minSeverity != "" {
				var err error
				parsedSev, err = model.ParseSeverity(minSeverity)
				if err != nil {
					return err
				}
			}

			ctx := cmd.Context()
			ec, err := app.evaluateHost(ctx)
			if err != nil {
				return err
			}

			executor := apt.NewExecutor(app.Runner)
			executor.RebootFlagPath = app.RebootFlagPath
			executor.RebootPkgsPath = app.RebootPkgsPath

			planOpts := plan.Options{
				MinSeverity: parsedSev,
				CVEs:        splitCSVFlags(cves),
				Advisories:  splitCSVFlags(advisories),
				UseLatest:   useLatest,
			}

			upgradePlan, err := plan.Build(ctx, ec.Host, ec.Meta.UpdatedAt, ec.Eval.Findings, planOpts, executor)
			if err != nil {
				return err
			}
			if upgradePlan.ExcludedUnknownSeverity > 0 && !app.Opts.Quiet {
				warnExcludedUnknownSeverity(app.Stderr, ec.Host, upgradePlan.ExcludedUnknownSeverity, parsedSev)
			}

			rebootBefore, rebootPkgsBefore := executor.CheckRebootRequired()
			upgradePlan.RebootRequired = rebootBefore

			if dryRun {
				result := model.UpgradeResult{
					DryRun:         true,
					Applied:        false,
					Plan:           upgradePlan,
					RebootRequired: rebootBefore,
					RebootPkgs:     rebootPkgsBefore,
				}
				if app.Opts.JSON {
					if err := render.WriteUpgradeJSON(app.Stdout, result); err != nil {
						return err
					}
				} else if !app.Opts.Quiet {
					render.NewTableRenderer(app.Stdout, app.Opts.NoColor).RenderUpgradeAudit(result)
				}
				if len(upgradePlan.DirectTargets) > 0 {
					return &ExitError{Code: ExitCodeUpdatesAvailable}
				}
				return nil
			}

			// Nothing fixable to install.
			if len(upgradePlan.DirectTargets) == 0 {
				result := model.UpgradeResult{
					DryRun:         false,
					Applied:        false,
					Plan:           upgradePlan,
					RebootRequired: rebootBefore,
					RebootPkgs:     rebootPkgsBefore,
				}
				if app.Opts.JSON {
					return render.WriteUpgradeJSON(app.Stdout, result)
				}
				if !app.Opts.Quiet {
					tr := render.NewTableRenderer(app.Stdout, app.Opts.NoColor)
					if len(upgradePlan.SkippedBlocked) > 0 {
						tr.RenderUpgradePlan(upgradePlan)
					}
					fmt.Fprintln(app.Stdout, "No fixable security upgrades match the requested criteria.")
				}
				return nil
			}

			// Resolver safety gates before applying changes to the host.
			if upgradePlan.HasRemovals && !allowRemovals {
				return fmt.Errorf("refusing to apply upgrade because APT solver proposes package removals (%s); inspect with --dry-run or pass --allow-removals", strings.Join(upgradePlan.SafetyWarnings, "; "))
			}
			for _, w := range upgradePlan.SafetyWarnings {
				if strings.HasPrefix(w, "unexpected version for ") && !useLatest {
					return fmt.Errorf("refusing to apply upgrade due to version mismatch (%s); inspect with --dry-run or pass --latest", w)
				}
			}

			// Confirmation gate when -y is not passed.
			if !yes {
				if app.Opts.JSON {
					return fmt.Errorf("refusing to apply upgrades in --json mode without -y/--yes; use --dry-run to preview")
				}
				tr := render.NewTableRenderer(app.Stdout, app.Opts.NoColor)
				tr.RenderUpgradePlan(upgradePlan)
				fmt.Fprint(app.Stdout, "Proceed with security upgrade? [y/N]: ")

				reader := bufio.NewReader(app.Stdin)
				answer, _ := reader.ReadString('\n')
				ans := strings.ToLower(strings.TrimSpace(answer))
				if ans != "y" && ans != "yes" {
					fmt.Fprintln(app.Stdout, "Upgrade aborted.")
					return nil
				}

				// Re-evaluate and re-simulate after confirmation to detect repository, hold,
				// or inventory drift that occurred while the prompt was open.
				freshEC, err := app.evaluateHost(ctx)
				if err != nil {
					return fmt.Errorf("re-evaluate host after confirmation: %w", err)
				}
				freshPlan, err := plan.Build(ctx, freshEC.Host, freshEC.Meta.UpdatedAt, freshEC.Eval.Findings, planOpts, executor)
				if err != nil {
					return fmt.Errorf("re-simulate upgrade after confirmation: %w", err)
				}
				if drifts := plan.DiffChanges(upgradePlan.Changes, freshPlan.Changes); len(drifts) > 0 {
					return fmt.Errorf("upgrade plan drifted while awaiting confirmation (%s); aborting without applying changes", strings.Join(drifts, "; "))
				}
				if freshPlan.HasRemovals && !allowRemovals {
					return fmt.Errorf("upgrade plan drifted to include package removals while awaiting confirmation; aborting without applying changes")
				}
			}

			// Bind every reviewed direct and transitive change to its exact architecture and version.
			boundSpecs, hasNewInstalls, autoMarkPkgs := plan.BoundTargets(upgradePlan)
			boundSimChanges, err := executor.SimulateBoundInstall(ctx, boundSpecs, allowRemovals, !hasNewInstalls)
			if err != nil {
				return fmt.Errorf("verify bound upgrade transaction before apply: %w", err)
			}
			if drifts := plan.DiffChanges(upgradePlan.Changes, boundSimChanges); len(drifts) > 0 {
				return fmt.Errorf("bound APT transaction diverged from reviewed plan (%s); aborting without applying changes", strings.Join(drifts, "; "))
			}

			execOpts := apt.UpgradeExecOptions{
				NonInteractive: yes || app.Opts.JSON,
				AllowRemovals:  allowRemovals,
				HasNewInstalls: hasNewInstalls,
				AutoMarkPkgs:   autoMarkPkgs,
			}
			if app.Opts.JSON {
				// Never leak apt-get logs onto stdout in JSON mode.
				if !app.Opts.Quiet {
					execOpts.Stdout = app.Stderr
					execOpts.Stderr = app.Stderr
				}
			} else if !app.Opts.Quiet {
				execOpts.Stdout = app.Stdout
				execOpts.Stderr = app.Stderr
			}

			if err := executor.ExecuteUpgrade(ctx, boundSpecs, execOpts); err != nil {
				return err
			}

			// Verify actual post-apply dpkg inventory and rescan targeted advisories.
			postEC, err := app.evaluateHost(ctx)
			if err != nil {
				return fmt.Errorf("post-apply verification failed to inspect host: %w", err)
			}
			if verifyIssues := plan.VerifyApplied(upgradePlan, postEC.Pkgs, postEC.Eval.Findings); len(verifyIssues) > 0 {
				return fmt.Errorf("post-apply verification failed (%s)", strings.Join(verifyIssues, "; "))
			}

			rebootAfter, rebootPkgsAfter := executor.CheckRebootRequired()
			upgradePlan.RebootRequired = rebootAfter

			result := model.UpgradeResult{
				DryRun:         false,
				Applied:        true,
				Verified:       true,
				Plan:           upgradePlan,
				RebootRequired: rebootAfter,
				RebootPkgs:     rebootPkgsAfter,
			}

			if app.Opts.JSON {
				return render.WriteUpgradeJSON(app.Stdout, result)
			}
			if !app.Opts.Quiet {
				render.NewTableRenderer(app.Stdout, app.Opts.NoColor).RenderUpgradeAudit(result)
			}
			return nil
		},
	}

	cmd.Flags().StringSliceVar(&cves, "cve", nil, "Target specific CVE ID(s), comma-separated or repeated")
	cmd.Flags().StringSliceVar(&advisories, "advisory", nil, "Target specific advisory ID(s) (DSA/USN/CVE), comma-separated or repeated")
	cmd.Flags().StringVar(&minSeverity, "severity", "", "Minimum severity threshold (critical, high, medium, low, negligible)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview the upgrade blast radius without modifying the host")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Assume yes to confirmation prompts and run APT non-interactively")
	cmd.Flags().BoolVar(&useLatest, "latest", false, "Upgrade targets to the latest APT candidate instead of the minimum fixed version")
	cmd.Flags().BoolVar(&allowRemovals, "allow-removals", false, "Allow applying upgrades when the APT solver proposes removing packages")

	return cmd
}
