package cli

import (
	"github.com/spf13/cobra"
	"github.com/git-johnson/suture/internal/eval"
	"github.com/git-johnson/suture/internal/model"
	"github.com/git-johnson/suture/internal/render"
)

func newListCmd(app *App) *cobra.Command {
	var (
		showFixable   bool
		showBlocked   bool
		showUnfixed   bool
		showUntracked bool
		showAll       bool
		minSeverity   string
		cves          []string
		advisories    []string
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List security findings matching state, severity, CVE, or advisory filters",
		RunE: func(cmd *cobra.Command, args []string) error {
			var parsedSev model.Severity
			if minSeverity != "" {
				var err error
				parsedSev, err = model.ParseSeverity(minSeverity)
				if err != nil {
					return err
				}
			}

			states := make(map[model.FindingState]bool)
			if showAll {
				states[model.StateFixable] = true
				states[model.StateBlocked] = true
				states[model.StateUnfixed] = true
				states[model.StateUntracked] = true
			} else {
				if showFixable {
					states[model.StateFixable] = true
				}
				if showBlocked {
					states[model.StateBlocked] = true
				}
				if showUnfixed {
					states[model.StateUnfixed] = true
				}
				if showUntracked {
					states[model.StateUntracked] = true
				}
				if len(states) == 0 {
					// Default to --fixable when no state flag is specified.
					states[model.StateFixable] = true
				}
			}

			ec, err := app.evaluateHost(cmd.Context())
			if err != nil {
				return err
			}

			filterOpts := eval.FilterOptions{
				States:      states,
				MinSeverity: parsedSev,
				CVEs:        splitCSVFlags(cves),
				Advisories:  splitCSVFlags(advisories),
			}
			filtered := eval.FilterFindings(ec.Eval.Findings, filterOpts)
			excludedUnknown := eval.CountExcludedUnknown(ec.Eval.Findings, filterOpts)
			if excludedUnknown > 0 && !app.Opts.Quiet {
				warnExcludedUnknownSeverity(app.Stderr, ec.Host, excludedUnknown, parsedSev)
			}

			fixableCount := 0
			for _, f := range filtered {
				if f.State == model.StateFixable {
					fixableCount++
				}
			}

			report := model.ListReport{
				Host:                    ec.Host,
				FeedUpdatedAt:           ec.Meta.UpdatedAt,
				Findings:                filtered,
				FixableCount:            fixableCount,
				ExcludedUnknownSeverity: excludedUnknown,
			}

			if app.Opts.JSON {
				if err := render.WriteListJSON(app.Stdout, report); err != nil {
					return err
				}
			} else if !app.Opts.Quiet {
				render.NewTableRenderer(app.Stdout, app.Opts.NoColor).RenderList(report)
			}

			if fixableCount > 0 {
				return &ExitError{Code: ExitCodeUpdatesAvailable}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&showFixable, "fixable", false, "Show fixable security advisories (default when no state flag is set)")
	cmd.Flags().BoolVar(&showBlocked, "blocked", false, "Show blocked security advisories")
	cmd.Flags().BoolVar(&showUnfixed, "unfixed", false, "Show unfixed security advisories")
	cmd.Flags().BoolVar(&showUntracked, "untracked", false, "Show untracked third-party or derivative packages")
	cmd.Flags().BoolVar(&showAll, "all", false, "Show findings across all states")
	cmd.Flags().StringVar(&minSeverity, "severity", "", "Minimum severity threshold (critical, high, medium, low, negligible)")
	cmd.Flags().StringSliceVar(&cves, "cve", nil, "Filter by CVE ID(s), comma-separated or repeated")
	cmd.Flags().StringSliceVar(&advisories, "advisory", nil, "Filter by advisory ID(s) (DSA/USN/CVE), comma-separated or repeated")

	return cmd
}
