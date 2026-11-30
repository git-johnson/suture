package apt

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/git-johnson/suture/internal/model"
)

var (
	// Matches: Inst pkg [oldver] (newver repo [arch])
	// or:      Inst pkg (newver repo [arch])
	instLineRe = regexp.MustCompile(`^Inst\s+(\S+)(?:\s+\[([^\]]+)\])?\s+\((\S+)(?:[^)]*\[([^\]]+)\])?`)
	// Matches: Remv pkg [oldver] ...
	remvLineRe = regexp.MustCompile(`^Remv\s+(\S+)\s+\[([^\]]+)\]`)
)

// Executor runs APT simulation and live delegated upgrades via CommandRunner.
type Executor struct {
	Runner         CommandRunner
	RebootFlagPath string
	RebootPkgsPath string
}

// NewExecutor creates an Executor backed by runner.
func NewExecutor(runner CommandRunner) *Executor {
	return &Executor{
		Runner:         runner,
		RebootFlagPath: "/var/run/reboot-required",
		RebootPkgsPath: "/var/run/reboot-required.pkgs",
	}
}

// SimulateUpgrade runs `apt-get -s -o Debug::NoLocking=true install --only-upgrade --no-install-recommends <targets...>`
// and parses the resulting Inst/Remv package changes.
func (e *Executor) SimulateUpgrade(ctx context.Context, targets []string) ([]model.PackageChange, error) {
	if len(targets) == 0 {
		return []model.PackageChange{}, nil
	}

	args := append([]string{"-s", "-o", "Debug::NoLocking=true", "install", "--only-upgrade", "--no-install-recommends"}, targets...)
	res, err := e.Runner.Run(ctx, "apt-get", args...)
	if err != nil {
		return nil, fmt.Errorf("apt-get simulation failed: %w (stderr: %s)", err, strings.TrimSpace(res.Stderr))
	}

	return ParseSimulationOutput(res.Stdout), nil
}

// SimulateBoundInstall runs a non-locking `apt-get -s install` against the exact pinned
// package specifications (both direct upgrades and transitive installs) to verify that APT
// produces the exact reviewed transaction before mutating the host.
func (e *Executor) SimulateBoundInstall(ctx context.Context, specs []string, allowRemovals bool, onlyUpgrade bool) ([]model.PackageChange, error) {
	if len(specs) == 0 {
		return []model.PackageChange{}, nil
	}

	args := []string{"-s", "-o", "Debug::NoLocking=true", "install", "--no-install-recommends"}
	if onlyUpgrade {
		args = append(args, "--only-upgrade")
	}
	if !allowRemovals {
		args = append(args, "--no-remove")
	}
	args = append(args, specs...)

	res, err := e.Runner.Run(ctx, "apt-get", args...)
	if err != nil {
		return nil, fmt.Errorf("apt-get bound simulation failed: %w (stderr: %s)", err, strings.TrimSpace(res.Stderr))
	}
	return ParseSimulationOutput(res.Stdout), nil
}

// ParseSimulationOutput parses `Inst` and `Remv` lines produced by `apt-get -s`.
func ParseSimulationOutput(output string) []model.PackageChange {
	var changes []model.PackageChange
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if m := instLineRe.FindStringSubmatch(line); len(m) >= 4 {
			name := m[1]
			fromVer := m[2]
			toVer := m[3]
			arch := ""
			if len(m) >= 5 {
				arch = strings.TrimSpace(m[4])
			}
			action := "install"
			if fromVer != "" {
				action = "upgrade"
			}
			changes = append(changes, model.PackageChange{
				Name:    name,
				Arch:    arch,
				FromVer: fromVer,
				ToVer:   toVer,
				Action:  action,
			})
			continue
		}
		if m := remvLineRe.FindStringSubmatch(line); len(m) == 3 {
			changes = append(changes, model.PackageChange{
				Name:    m[1],
				FromVer: m[2],
				Action:  "remove",
			})
		}
	}
	return changes
}

// UpgradeExecOptions configures live delegated `apt-get install`.
type UpgradeExecOptions struct {
	NonInteractive bool
	AllowRemovals  bool
	HasNewInstalls bool     // True when bound targets include newly installed transitive dependencies
	AutoMarkPkgs   []string // Newly installed transitive packages to mark auto via `apt-mark auto`
	Stdout         io.Writer
	Stderr         io.Writer
}

// ExecuteUpgrade delegates installation of pinned targets to `apt-get install`.
// When AllowRemovals is false, `--no-remove` is enforced at the APT layer.
// When HasNewInstalls is false, `--only-upgrade` is passed; when bound targets include
// explicitly pinned newly installed transitive dependencies, `--only-upgrade` is omitted
// so APT installs those exact reviewed dependency versions instead of skipping them.
func (e *Executor) ExecuteUpgrade(ctx context.Context, targets []string, opts UpgradeExecOptions) error {
	if len(targets) == 0 {
		return nil
	}

	runOpts := RunOptions{
		Stdout: opts.Stdout,
		Stderr: opts.Stderr,
	}
	if opts.NonInteractive {
		runOpts.Env = []string{"DEBIAN_FRONTEND=noninteractive"}
	}

	args := []string{"install"}
	if !opts.HasNewInstalls {
		args = append(args, "--only-upgrade")
	}
	args = append(args, "--no-install-recommends")
	if !opts.AllowRemovals {
		args = append(args, "--no-remove")
	}
	args = append(args, "-y")
	args = append(args, targets...)

	res, err := e.Runner.RunWithOptions(ctx, runOpts, "apt-get", args...)
	if err != nil {
		return fmt.Errorf("apt-get install failed: %w (stderr: %s)", err, strings.TrimSpace(res.Stderr))
	}

	// Preserve APT auto-installed state for explicitly pinned newly installed transitive dependencies.
	if len(opts.AutoMarkPkgs) > 0 {
		markArgs := append([]string{"auto"}, opts.AutoMarkPkgs...)
		_, _ = e.Runner.Run(ctx, "apt-mark", markArgs...)
	}

	return nil
}

// CheckRebootRequired inspects /var/run/reboot-required and /var/run/reboot-required.pkgs.
func (e *Executor) CheckRebootRequired() (bool, []string) {
	flagPath := e.RebootFlagPath
	if flagPath == "" {
		flagPath = "/var/run/reboot-required"
	}
	if _, err := os.Stat(flagPath); err != nil {
		return false, nil
	}

	pkgsPath := e.RebootPkgsPath
	if pkgsPath == "" {
		pkgsPath = "/var/run/reboot-required.pkgs"
	}
	data, err := os.ReadFile(pkgsPath)
	if err != nil {
		return true, nil
	}
	seen := make(map[string]bool)
	var pkgs []string
	for _, line := range strings.Split(string(data), "\n") {
		p := strings.TrimSpace(line)
		if p != "" && !seen[p] {
			seen[p] = true
			pkgs = append(pkgs, p)
		}
	}
	return true, pkgs
}
