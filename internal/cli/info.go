package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/git-johnson/suture/internal/apt"
	"github.com/git-johnson/suture/internal/eval"
	"github.com/git-johnson/suture/internal/feed"
	"github.com/git-johnson/suture/internal/model"
	"github.com/git-johnson/suture/internal/render"
)

func newInfoCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "info <ID>",
		Short: "Inspect a single CVE, DSA, or USN advisory against the current host",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			query := args[0]
			ctx := cmd.Context()

			cfg, hostInfo, provider, cache, err := app.loadConfigAndHost(ctx)
			if err != nil {
				return err
			}

			var advisories []model.Advisory
			var meta model.FeedMetadata
			if loader, ok := provider.(feed.AllAdvisoriesLoader); ok {
				advisories, meta, err = loader.LoadAll(ctx, hostInfo)
			} else {
				advisories, meta, err = provider.Load(ctx, hostInfo)
			}
			if err != nil {
				return err
			}

			now := time.Now()
			if app.Now != nil {
				now = app.Now()
			}
			if cache.IsStale(meta, now) && !app.Opts.Quiet {
				cache.WarnIfStale(app.Stderr, meta, now)
			}

			var matched []model.Advisory
			for _, adv := range advisories {
				if adv.MatchesID(query) {
					matched = append(matched, adv)
				}
			}

			collector := apt.NewInventoryCollector(app.Runner, cfg.TrustedOrigins)
			pkgs, err := collector.Collect(ctx, hostInfo)
			if err != nil {
				return err
			}

			// Evaluate only matched advisories against official host packages.
			evalRes := eval.Evaluate(hostInfo, pkgs, matched)
			var activeFindings []model.Finding
			affectedKeys := make(map[string]bool)
			for _, f := range evalRes.Findings {
				if f.State == model.StateUntracked {
					continue
				}
				if f.Advisory.MatchesID(query) {
					activeFindings = append(activeFindings, f)
					affectedKeys[f.Advisory.ID+"|"+f.Advisory.SourcePkg] = true
				}
			}

			var notAffected []model.Advisory
			for _, adv := range matched {
				if !affectedKeys[adv.ID+"|"+adv.SourcePkg] {
					notAffected = append(notAffected, adv)
				}
			}

			if len(matched) == 0 && !app.Opts.JSON && !app.Opts.Quiet {
				fmt.Fprintf(app.Stderr, "no advisory matching %q found in %s (%s) feed\n", query, hostInfo.BaseDistro, hostInfo.Codename)
			}

			report := model.InfoReport{
				Query:       query,
				Host:        hostInfo,
				Findings:    activeFindings,
				NotAffected: notAffected,
			}

			if app.Opts.JSON {
				return render.WriteInfoJSON(app.Stdout, report)
			}
			if !app.Opts.Quiet {
				render.NewTableRenderer(app.Stdout, app.Opts.NoColor).RenderInfo(report)
			}
			return nil
		},
	}

	return cmd
}
