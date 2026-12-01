package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/git-johnson/suture/internal/apt"
	"github.com/git-johnson/suture/internal/buildinfo"
	"github.com/git-johnson/suture/internal/config"
	"github.com/git-johnson/suture/internal/eval"
	"github.com/git-johnson/suture/internal/feed"
	"github.com/git-johnson/suture/internal/host"
	"github.com/git-johnson/suture/internal/model"
)

const (
	ExitCodeOK               = 0
	ExitCodeError            = 1
	ExitCodeUpdatesAvailable = 100
)

// ExitError carries an explicit process exit code (e.g. 100 for updates available).
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

func (e *ExitError) Unwrap() error {
	return e.Err
}

// GlobalOptions holds root CLI flags shared across subcommands.
type GlobalOptions struct {
	JSON       bool
	ConfigPath string
	NoColor    bool
	Quiet      bool
}

// App bundles injectable dependencies for CLI execution and testing.
type App struct {
	Opts           GlobalOptions
	Runner         apt.CommandRunner
	HTTPClient     *http.Client
	Stdout         io.Writer
	Stderr         io.Writer
	Stdin          io.Reader
	OSReleasePath  string
	APTDir         string
	RebootFlagPath string
	RebootPkgsPath string
	Now            func() time.Time
}

// NewDefaultApp constructs an App wired to real OS streams and subprocess execution.
func NewDefaultApp() *App {
	return &App{
		Runner:         apt.NewExecRunner(),
		Stdout:         os.Stdout,
		Stderr:         os.Stderr,
		Stdin:          os.Stdin,
		OSReleasePath:  host.DefaultOSReleasePath,
		APTDir:         host.DefaultAPTSourcesRoot,
		RebootFlagPath: "/var/run/reboot-required",
		RebootPkgsPath: "/var/run/reboot-required.pkgs",
		Now:            time.Now,
	}
}

// NewRootCmd constructs the Cobra root command and registers all subcommands.
func NewRootCmd(app *App) *cobra.Command {
	if app == nil {
		app = NewDefaultApp()
	}

	rootCmd := &cobra.Command{
		Use:           "suture",
		Version:       buildinfo.Summary(),
		Short:         "Security errata visibility and targeted upgrades for APT-based Linux hosts",
		Long:          "suture brings dnf updateinfo and targeted CVE/advisory security patching workflows to Debian, Ubuntu, and APT derivatives.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.SetOut(app.Stdout)
	rootCmd.SetErr(app.Stderr)
	if app.Stdin != nil {
		rootCmd.SetIn(app.Stdin)
	}

	pf := rootCmd.PersistentFlags()
	pf.BoolVar(&app.Opts.JSON, "json", false, "Emit strict machine-readable JSON to stdout")
	pf.StringVar(&app.Opts.ConfigPath, "config", "", "Path to config file (default /etc/suture/config.yaml)")
	pf.BoolVar(&app.Opts.NoColor, "no-color", false, "Disable ANSI terminal colors")
	pf.BoolVar(&app.Opts.Quiet, "quiet", false, "Suppress non-essential warnings and status messages")

	rootCmd.AddCommand(
		newSyncCmd(app),
		newStatusCmd(app),
		newListCmd(app),
		newInfoCmd(app),
		newUpgradeCmd(app),
	)

	return rootCmd
}

// Execute runs the root CLI command and returns the process exit code.
func Execute() int {
	app := NewDefaultApp()
	cmd := NewRootCmd(app)
	err := cmd.Execute()
	if err == nil {
		return ExitCodeOK
	}

	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		if exitErr.Err != nil {
			fmt.Fprintf(app.Stderr, "Error: %v\n", exitErr.Err)
		}
		return exitErr.Code
	}

	fmt.Fprintf(app.Stderr, "Error: %v\n", err)
	return ExitCodeError
}

type evaluatedContext struct {
	Cfg      config.Config
	Host     model.HostInfo
	Provider feed.FeedProvider
	Cache    *feed.Cache
	Meta     model.FeedMetadata
	Stale    bool
	Pkgs     []model.InstalledPkg
	Eval     eval.Result
}

func (a *App) loadConfigAndHost(ctx context.Context) (config.Config, model.HostInfo, feed.FeedProvider, *feed.Cache, error) {
	cfg, err := config.Load(a.Opts.ConfigPath)
	if err != nil {
		return config.Config{}, model.HostInfo{}, nil, nil, err
	}

	hostInfo, err := host.Detect(ctx, a.Runner, host.DetectOptions{
		OSReleasePath: a.OSReleasePath,
		APTDir:        a.APTDir,
	})
	if err != nil {
		return config.Config{}, model.HostInfo{}, nil, nil, err
	}

	provider, err := feed.NewProvider(hostInfo.BaseDistro, cfg, a.HTTPClient)
	if err != nil {
		return config.Config{}, model.HostInfo{}, nil, nil, err
	}

	cache := feed.NewCache(cfg.CacheDir, cfg.CacheTTL)
	return cfg, hostInfo, provider, cache, nil
}

func (a *App) evaluateHost(ctx context.Context) (evaluatedContext, error) {
	cfg, hostInfo, provider, cache, err := a.loadConfigAndHost(ctx)
	if err != nil {
		return evaluatedContext{}, err
	}

	collector := apt.NewInventoryCollector(a.Runner, cfg.TrustedOrigins)
	pkgs, err := collector.Collect(ctx, hostInfo)
	if err != nil {
		return evaluatedContext{}, err
	}

	var advisories []model.Advisory
	var meta model.FeedMetadata
	if filteredLoader, ok := provider.(feed.SourceFilteredLoader); ok {
		sourceSet := make(map[string]bool, len(pkgs))
		for _, pkg := range pkgs {
			if !pkg.IsOfficialOrigin {
				continue
			}
			src := pkg.SourceName
			if src == "" {
				src = pkg.Name
			}
			sourceSet[src] = true
		}
		advisories, meta, err = filteredLoader.LoadForSources(ctx, hostInfo, sourceSet)
	} else {
		advisories, meta, err = provider.Load(ctx, hostInfo)
	}
	if err != nil {
		return evaluatedContext{}, err
	}

	now := time.Now()
	if a.Now != nil {
		now = a.Now()
	}
	stale := cache.IsStale(meta, now)
	if stale && !a.Opts.Quiet {
		cache.WarnIfStale(a.Stderr, meta, now)
	}

	evalRes := eval.Evaluate(hostInfo, pkgs, advisories)

	return evaluatedContext{
		Cfg:      cfg,
		Host:     hostInfo,
		Provider: provider,
		Cache:    cache,
		Meta:     meta,
		Stale:    stale,
		Pkgs:     pkgs,
		Eval:     evalRes,
	}, nil
}

func (a *App) checkRebootRequired() (bool, []string) {
	flagPath := a.RebootFlagPath
	if flagPath == "" {
		flagPath = "/var/run/reboot-required"
	}
	if _, err := os.Stat(flagPath); err != nil {
		return false, nil
	}

	pkgsPath := a.RebootPkgsPath
	if pkgsPath == "" {
		pkgsPath = "/var/run/reboot-required.pkgs"
	}
	data, err := os.ReadFile(pkgsPath)
	if err != nil {
		return true, nil
	}
	var pkgs []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		p := strings.TrimSpace(line)
		if p != "" && !seen[p] {
			seen[p] = true
			pkgs = append(pkgs, p)
		}
	}
	return true, pkgs
}

func splitCSVFlags(values []string) []string {
	var out []string
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func warnExcludedUnknownSeverity(w io.Writer, hostInfo model.HostInfo, count int, minSev model.Severity) {
	if w == nil || count <= 0 {
		return
	}
	if hostInfo.BaseDistro == "debian" {
		fmt.Fprintf(w, "warning: %d matching finding(s) have 'unknown' vendor severity and were excluded by --severity %s (Debian Security Tracker leaves most CVEs as 'not yet assigned')\n", count, minSev)
		return
	}
	fmt.Fprintf(w, "warning: %d matching finding(s) have 'unknown' vendor severity and were excluded by --severity %s\n", count, minSev)
}
