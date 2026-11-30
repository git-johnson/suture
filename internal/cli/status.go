package cli

import (
	"github.com/spf13/cobra"
	"github.com/git-johnson/suture/internal/model"
	"github.com/git-johnson/suture/internal/render"
)

func newStatusCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show host security posture summary across fixable, blocked, unfixed, and untracked states",
		RunE: func(cmd *cobra.Command, args []string) error {
			ec, err := app.evaluateHost(cmd.Context())
			if err != nil {
				return err
			}

			rebootReq, _ := app.checkRebootRequired()
			report := model.StatusReport{
				Host:           ec.Host,
				Feed:           ec.Meta,
				FeedStale:      ec.Stale,
				Counts:         ec.Eval.Counts,
				RebootRequired: rebootReq,
			}

			if app.Opts.JSON {
				if err := render.WriteStatusJSON(app.Stdout, report); err != nil {
					return err
				}
			} else if !app.Opts.Quiet {
				render.NewTableRenderer(app.Stdout, app.Opts.NoColor).RenderStatus(report)
			}

			if report.Counts.Fixable > 0 {
				return &ExitError{Code: ExitCodeUpdatesAvailable}
			}
			return nil
		},
	}

	return cmd
}
