package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/git-johnson/suture/internal/apt"
	"github.com/git-johnson/suture/internal/feed"
	"github.com/git-johnson/suture/internal/model"
	"github.com/git-johnson/suture/internal/render"
)

func newSyncCmd(app *App) *cobra.Command {
	var noAptUpdate bool
	var force bool

	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Update APT metadata and refresh the local security advisory feed cache",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			_, hostInfo, provider, _, err := app.loadConfigAndHost(ctx)
			if err != nil {
				return err
			}

			aptUpdated := false
			if !noAptUpdate {
				runOpts := apt.RunOptions{}
				if app.Opts.JSON || app.Opts.Quiet {
					runOpts.Env = []string{"DEBIAN_FRONTEND=noninteractive"}
				} else {
					runOpts.Stdout = app.Stderr
					runOpts.Stderr = app.Stderr
				}
				res, err := app.Runner.RunWithOptions(ctx, runOpts, "apt-get", "update")
				if err != nil {
					return fmt.Errorf("apt-get update failed: %w (stderr: %s)", err, strings.TrimSpace(res.Stderr))
				}
				aptUpdated = true
			}

			meta, err := provider.Sync(ctx, hostInfo, feed.SyncOptions{Force: force})
			if err != nil {
				return err
			}

			report := model.SyncReport{
				Host:       hostInfo,
				AptUpdated: aptUpdated,
				Feed:       meta,
			}

			if app.Opts.JSON {
				return render.WriteSyncJSON(app.Stdout, report)
			}
			if !app.Opts.Quiet {
				render.NewTableRenderer(app.Stdout, app.Opts.NoColor).RenderSync(report)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&noAptUpdate, "no-apt-update", false, "Skip running 'apt-get update'")
	cmd.Flags().BoolVar(&force, "force", false, "Force re-downloading the advisory feed, ignoring ETag/Last-Modified")

	return cmd
}
