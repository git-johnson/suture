package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/git-johnson/suture/internal/apt"
	"github.com/git-johnson/suture/internal/model"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type cliMockRunner struct {
	handlers map[string]func(args []string) (apt.CommandResult, error)
}

func (m *cliMockRunner) Run(_ context.Context, name string, args ...string) (apt.CommandResult, error) {
	if fn, ok := m.handlers[name]; ok {
		return fn(args)
	}
	return apt.CommandResult{}, fmt.Errorf("unexpected command: %s %v", name, args)
}

func (m *cliMockRunner) RunWithOptions(ctx context.Context, _ apt.RunOptions, name string, args ...string) (apt.CommandResult, error) {
	return m.Run(ctx, name, args...)
}

func TestCLIReadOnlyPipelineDebian(t *testing.T) {
	trackerJSON, err := os.ReadFile(filepath.Join("..", "..", "testdata", "debian-tracker.json"))
	if err != nil {
		t.Fatal(err)
	}
	dpkgOut, err := os.ReadFile(filepath.Join("..", "..", "testdata", "dpkg-query.txt"))
	if err != nil {
		t.Fatal(err)
	}
	policyOut, err := os.ReadFile(filepath.Join("..", "..", "testdata", "apt-cache-policy.txt"))
	if err != nil {
		t.Fatal(err)
	}

	httpClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			hdr.Set("ETag", `"v1"`)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     hdr,
				Body:       io.NopCloser(bytes.NewReader(trackerJSON)),
			}, nil
		}),
	}

	cacheDir := t.TempDir()
	aptDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgContent := fmt.Sprintf("cache_dir: %s\nmirrors:\n  debian: https://mock.local/debian.json\n", cacheDir)
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o644); err != nil {
		t.Fatal(err)
	}

	runner := &cliMockRunner{
		handlers: map[string]func(args []string) (apt.CommandResult, error){
			"dpkg": func(args []string) (apt.CommandResult, error) {
				return apt.CommandResult{Stdout: "amd64\n"}, nil
			},
			"apt-get": func(args []string) (apt.CommandResult, error) {
				return apt.CommandResult{Stdout: "Hit:1 http://deb.debian.org/debian bookworm InRelease\n"}, nil
			},
			"dpkg-query": func(args []string) (apt.CommandResult, error) {
				return apt.CommandResult{Stdout: string(dpkgOut)}, nil
			},
			"apt-mark": func(args []string) (apt.CommandResult, error) {
				return apt.CommandResult{Stdout: ""}, nil
			},
			"apt-cache": func(args []string) (apt.CommandResult, error) {
				return apt.CommandResult{Stdout: string(policyOut)}, nil
			},
		},
	}

	runCLI := func(args ...string) (string, string, error) {
		var stdout, stderr bytes.Buffer
		app := &App{
			Runner:         runner,
			HTTPClient:     httpClient,
			Stdout:         &stdout,
			Stderr:         &stderr,
			OSReleasePath:  filepath.Join("..", "..", "testdata", "os-release-debian12"),
			APTDir:         aptDir,
			RebootFlagPath: filepath.Join(t.TempDir(), "no-reboot"),
		}
		cmd := NewRootCmd(app)
		cmd.SetArgs(append([]string{"--config", cfgPath}, args...))
		err := cmd.Execute()
		return stdout.String(), stderr.String(), err
	}

	// 1. suture sync --json
	out, _, err := runCLI("sync", "--json")
	if err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	var syncRep model.SyncReport
	if err := json.Unmarshal([]byte(out), &syncRep); err != nil {
		t.Fatalf("invalid sync JSON: %v\n%s", err, out)
	}
	if !syncRep.AptUpdated || syncRep.Feed.RecordCount != 4 {
		t.Errorf("unexpected sync report: %+v", syncRep)
	}

	// 2. suture status --json -> exit 100 because openssl CVE-2024-5535 is fixable
	out, _, err = runCLI("status", "--json")
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != ExitCodeUpdatesAvailable {
		t.Fatalf("expected ExitError(100), got %v", err)
	}
	var statusRep model.StatusReport
	if err := json.Unmarshal([]byte(out), &statusRep); err != nil {
		t.Fatalf("invalid status JSON: %v\n%s", err, out)
	}
	if statusRep.Counts.Fixable != 1 || statusRep.Counts.Unfixed != 1 || statusRep.Counts.Untracked != 2 {
		t.Errorf("unexpected status counts: %+v", statusRep.Counts)
	}

	// 3. suture list --untracked --json -> exit 0 (no fixable in filtered set)
	out, _, err = runCLI("list", "--untracked", "--json")
	if err != nil {
		t.Fatalf("expected nil error for --untracked list, got %v", err)
	}
	var listRep model.ListReport
	if err := json.Unmarshal([]byte(out), &listRep); err != nil {
		t.Fatalf("invalid list JSON: %v\n%s", err, out)
	}
	if len(listRep.Findings) != 2 || listRep.FixableCount != 0 {
		t.Errorf("expected 2 untracked findings and 0 fixable, got %+v", listRep)
	}

	// 4. suture info CVE-2024-5535 --json
	out, _, err = runCLI("info", "CVE-2024-5535", "--json")
	if err != nil {
		t.Fatalf("info failed: %v", err)
	}
	var infoRep model.InfoReport
	if err := json.Unmarshal([]byte(out), &infoRep); err != nil {
		t.Fatalf("invalid info JSON: %v\n%s", err, out)
	}
	if len(infoRep.Findings) != 1 || infoRep.Findings[0].State != model.StateFixable {
		t.Errorf("expected 1 fixable finding for CVE-2024-5535, got %+v", infoRep)
	}
}

func TestCLIUbuntuESMPhasedTier2AndInfoByUSN(t *testing.T) {
	ubuntuOSV, err := os.ReadFile(filepath.Join("..", "..", "testdata", "ubuntu-osv.json"))
	if err != nil {
		t.Fatal(err)
	}

	dpkgOut := "openssl\tamd64\t3.0.13-0ubuntu3\topenssl\t3.0.13-0ubuntu3\tinstall ok installed\n" +
		"redis-server\tamd64\t5:7.0.15-1ubuntu0.24.04.1\tredis\t5:7.0.15-1ubuntu0.24.04.1\tinstall ok installed\n" +
		"curl\tamd64\t8.5.0-2ubuntu10.1\tcurl\t8.5.0-2ubuntu10.1\tinstall ok installed\n" +
		"mintupdate\tall\t6.0.9\tmintupdate\t6.0.9\tinstall ok installed\n"

	policyNoESM := `openssl:
  Installed: 3.0.13-0ubuntu3
  Candidate: 3.0.13-0ubuntu3.2
  Version table:
     3.0.13-0ubuntu3.2 500
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
 *** 3.0.13-0ubuntu3 500
        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
        100 /var/lib/dpkg/status
redis-server:
  Installed: 5:7.0.15-1ubuntu0.24.04.1
  Candidate: 5:7.0.15-1ubuntu0.24.04.1
  Version table:
 *** 5:7.0.15-1ubuntu0.24.04.1 500
        500 http://archive.ubuntu.com/ubuntu noble/universe amd64 Packages
        100 /var/lib/dpkg/status
curl:
  Installed: 8.5.0-2ubuntu10.1
  Candidate: 8.5.0-2ubuntu10.2
  Version table:
     8.5.0-2ubuntu10.2 500 (phased 40%)
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
 *** 8.5.0-2ubuntu10.1 500
        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
        100 /var/lib/dpkg/status
mintupdate:
  Installed: 6.0.9
  Candidate: 6.0.9
  Version table:
 *** 6.0.9 500
        500 http://packages.linuxmint.com wilma/main all Packages
        100 /var/lib/dpkg/status
`

	policyWithESM := `openssl:
  Installed: 3.0.13-0ubuntu3
  Candidate: 3.0.13-0ubuntu3.2
  Version table:
     3.0.13-0ubuntu3.2 500
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
 *** 3.0.13-0ubuntu3 500
        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
        100 /var/lib/dpkg/status
redis-server:
  Installed: 5:7.0.15-1ubuntu0.24.04.1
  Candidate: 5:7.0.15-1ubuntu0.24.04.1+esm1
  Version table:
     5:7.0.15-1ubuntu0.24.04.1+esm1 510
        510 https://esm.ubuntu.com/apps/ubuntu noble-apps-security/main amd64 Packages
 *** 5:7.0.15-1ubuntu0.24.04.1 500
        500 http://archive.ubuntu.com/ubuntu noble/universe amd64 Packages
        100 /var/lib/dpkg/status
curl:
  Installed: 8.5.0-2ubuntu10.1
  Candidate: 8.5.0-2ubuntu10.2
  Version table:
     8.5.0-2ubuntu10.2 500 (phased 40%)
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
 *** 8.5.0-2ubuntu10.1 500
        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
        100 /var/lib/dpkg/status
mintupdate:
  Installed: 6.0.9
  Candidate: 6.0.9
  Version table:
 *** 6.0.9 500
        500 http://packages.linuxmint.com wilma/main all Packages
        100 /var/lib/dpkg/status
`

	httpClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"ETag": []string{`"u1"`}},
				Body:       io.NopCloser(bytes.NewReader(ubuntuOSV)),
			}, nil
		}),
	}

	cacheDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("cache_dir: %s\nmirrors:\n  ubuntu: https://mock.local/ubuntu-osv.json\n", cacheDir)), 0o644); err != nil {
		t.Fatal(err)
	}

	runScenario := func(aptDir, policyOut string, args ...string) (string, error) {
		var stdout, stderr bytes.Buffer
		runner := &cliMockRunner{
			handlers: map[string]func(args []string) (apt.CommandResult, error){
				"dpkg":       func(args []string) (apt.CommandResult, error) { return apt.CommandResult{Stdout: "amd64\n"}, nil },
				"apt-get":    func(args []string) (apt.CommandResult, error) { return apt.CommandResult{}, nil },
				"dpkg-query": func(args []string) (apt.CommandResult, error) { return apt.CommandResult{Stdout: dpkgOut}, nil },
				"apt-mark":   func(args []string) (apt.CommandResult, error) { return apt.CommandResult{}, nil },
				"apt-cache":  func(args []string) (apt.CommandResult, error) { return apt.CommandResult{Stdout: policyOut}, nil },
			},
		}
		app := &App{
			Runner:         runner,
			HTTPClient:     httpClient,
			Stdout:         &stdout,
			Stderr:         &stderr,
			OSReleasePath:  filepath.Join("..", "..", "testdata", "os-release-linuxmint"),
			APTDir:         aptDir,
			RebootFlagPath: filepath.Join(t.TempDir(), "no-reboot"),
		}
		cmd := NewRootCmd(app)
		cmd.SetArgs(append([]string{"--config", cfgPath}, args...))
		err := cmd.Execute()
		return stdout.String(), err
	}

	noESMAptDir := t.TempDir()
	if _, err := runScenario(noESMAptDir, policyNoESM, "sync", "--no-apt-update", "--json"); err != nil {
		t.Fatalf("ubuntu sync failed: %v", err)
	}

	// Host without ESM: Tier 2 Linux Mint (base ubuntu noble):
	// openssl -> fixable, redis -> blocked(requires-ubuntu-pro), curl -> blocked(phased-update), mintupdate -> untracked
	out, err := runScenario(noESMAptDir, policyNoESM, "status", "--json")
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != ExitCodeUpdatesAvailable {
		t.Fatalf("expected exit 100, got %v", err)
	}
	var stNoESM model.StatusReport
	if err := json.Unmarshal([]byte(out), &stNoESM); err != nil {
		t.Fatalf("invalid status json: %v", err)
	}
	if stNoESM.Host.Tier != model.TierInherited || stNoESM.Host.BaseDistro != "ubuntu" || stNoESM.Host.ProESMAttached {
		t.Errorf("unexpected Tier 2 host info: %+v", stNoESM.Host)
	}
	if stNoESM.Counts.Fixable != 1 || stNoESM.Counts.Blocked != 2 || stNoESM.Counts.Untracked != 1 {
		t.Errorf("unexpected counts without ESM: %+v", stNoESM.Counts)
	}
	if stNoESM.Counts.BlockedByReason[string(model.BlockUbuntuPro)] != 1 || stNoESM.Counts.BlockedByReason[string(model.BlockPhased)] != 1 {
		t.Errorf("expected requires-ubuntu-pro=1 and phased-update=1, got %+v", stNoESM.Counts.BlockedByReason)
	}

	// Host WITH ESM attached: redis becomes fixable!
	withESMAptDir := t.TempDir()
	sourcesD := filepath.Join(withESMAptDir, "sources.list.d")
	if err := os.MkdirAll(sourcesD, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourcesD, "ubuntu-esm-apps.list"), []byte("deb https://esm.ubuntu.com/apps/ubuntu noble-apps-security main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err = runScenario(withESMAptDir, policyWithESM, "status", "--json")
	if !errors.As(err, &exitErr) || exitErr.Code != ExitCodeUpdatesAvailable {
		t.Fatalf("expected exit 100, got %v", err)
	}
	var stWithESM model.StatusReport
	if err := json.Unmarshal([]byte(out), &stWithESM); err != nil {
		t.Fatalf("invalid status json: %v", err)
	}
	if !stWithESM.Host.ProESMAttached || stWithESM.Counts.Fixable != 2 || stWithESM.Counts.Blocked != 1 {
		t.Errorf("expected ProESMAttached=true, Fixable=2, Blocked=1 (phased only); got host=%+v counts=%+v", stWithESM.Host, stWithESM.Counts)
	}

	// Lookup via USN alias: `suture info USN-6848-1 --json`
	out, err = runScenario(noESMAptDir, policyNoESM, "info", "USN-6848-1", "--json")
	if err != nil {
		t.Fatalf("info USN-6848-1 failed: %v", err)
	}
	var infoRep model.InfoReport
	if err := json.Unmarshal([]byte(out), &infoRep); err != nil {
		t.Fatalf("invalid info json: %v", err)
	}
	if len(infoRep.Findings) != 1 || infoRep.Findings[0].Advisory.ID != "CVE-2024-5535" {
		t.Errorf("expected USN-6848-1 lookup to resolve CVE-2024-5535, got %+v", infoRep)
	}
}

func TestCLIUpgradeDryRunInteractiveAndLive(t *testing.T) {
	trackerJSON, err := os.ReadFile(filepath.Join("..", "..", "testdata", "debian-tracker.json"))
	if err != nil {
		t.Fatal(err)
	}
	dpkgOut, err := os.ReadFile(filepath.Join("..", "..", "testdata", "dpkg-query.txt"))
	if err != nil {
		t.Fatal(err)
	}
	policyOut, err := os.ReadFile(filepath.Join("..", "..", "testdata", "apt-cache-policy.txt"))
	if err != nil {
		t.Fatal(err)
	}
	simOut, err := os.ReadFile(filepath.Join("..", "..", "testdata", "apt-get-simulate.txt"))
	if err != nil {
		t.Fatal(err)
	}

	httpClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"ETag": []string{`"v1"`}},
				Body:       io.NopCloser(bytes.NewReader(trackerJSON)),
			}, nil
		}),
	}

	cacheDir := t.TempDir()
	aptDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("cache_dir: %s\nmirrors:\n  debian: https://mock.local/debian.json\n", cacheDir)), 0o644); err != nil {
		t.Fatal(err)
	}

	rebootDir := t.TempDir()
	rebootFlag := filepath.Join(rebootDir, "reboot-required")
	rebootPkgs := filepath.Join(rebootDir, "reboot-required.pkgs")

	postDpkgOut := "openssl\tamd64\t3.0.13-1~deb12u1\topenssl\t3.0.13-1~deb12u1\tinstall ok installed\n" +
		"libssl3\tamd64\t3.0.13-1~deb12u1\topenssl\t3.0.13-1~deb12u1\tinstall ok installed\n" +
		"libcrypto-helper3\tamd64\t1.0.2-1\tlibcrypto-helper\t1.0.2-1\tinstall ok installed\n" +
		"curl\tamd64\t7.88.1-10+deb12u5\tcurl\t7.88.1-10+deb12u5\tinstall ok installed\n" +
		"libcurl4\tamd64\t7.88.1-10+deb12u5\tcurl\t7.88.1-10+deb12u5\tinstall ok installed\n" +
		"docker-ce\tamd64\t5:26.1.3-1~debian.12~bookworm\tdocker-ce\t5:26.1.3-1~debian.12~bookworm\tinstall ok installed\n" +
		"zlib1g\tamd64\t1:1.2.13.dfsg-1\tzlib\t1:1.2.13.dfsg-1\thold ok installed\n" +
		"custom-local\tall\t0.1.0\t\t\tinstall ok installed\n"

	liveInstallCalled := false
	runner := &cliMockRunner{
		handlers: map[string]func(args []string) (apt.CommandResult, error){
			"dpkg": func(args []string) (apt.CommandResult, error) { return apt.CommandResult{Stdout: "amd64\n"}, nil },
			"dpkg-query": func(args []string) (apt.CommandResult, error) {
				if liveInstallCalled {
					return apt.CommandResult{Stdout: postDpkgOut}, nil
				}
				return apt.CommandResult{Stdout: string(dpkgOut)}, nil
			},
			"apt-mark":  func(args []string) (apt.CommandResult, error) { return apt.CommandResult{}, nil },
			"apt-cache": func(args []string) (apt.CommandResult, error) { return apt.CommandResult{Stdout: string(policyOut)}, nil },
			"apt-get": func(args []string) (apt.CommandResult, error) {
				if len(args) > 0 && args[0] == "-s" {
					return apt.CommandResult{Stdout: string(simOut)}, nil
				}
				if len(args) > 0 && args[0] == "install" {
					liveInstallCalled = true
					// Simulate maintainer script touching /var/run/reboot-required
					_ = os.WriteFile(rebootFlag, []byte("*** System restart required ***\n"), 0o644)
					_ = os.WriteFile(rebootPkgs, []byte("openssl\n"), 0o644)
					return apt.CommandResult{Stdout: "Setting up openssl (3.0.13-1~deb12u1) ...\n"}, nil
				}
				return apt.CommandResult{}, nil
			},
		},
	}

	runCLI := func(stdin string, args ...string) (string, string, error) {
		var stdout, stderr bytes.Buffer
		app := &App{
			Runner:         runner,
			HTTPClient:     httpClient,
			Stdout:         &stdout,
			Stderr:         &stderr,
			Stdin:          bytes.NewBufferString(stdin),
			OSReleasePath:  filepath.Join("..", "..", "testdata", "os-release-debian12"),
			APTDir:         aptDir,
			RebootFlagPath: rebootFlag,
			RebootPkgsPath: rebootPkgs,
		}
		cmd := NewRootCmd(app)
		cmd.SetArgs(append([]string{"--config", cfgPath}, args...))
		err := cmd.Execute()
		return stdout.String(), stderr.String(), err
	}

	// Sync first
	if _, _, err := runCLI("", "sync", "--no-apt-update", "--json"); err != nil {
		t.Fatalf("sync failed: %v", err)
	}

	// 1. Dry-run JSON exits 100, includes direct + transitive changes, removal safety warning, and skipped blocked advisories
	out, _, err := runCLI("", "upgrade", "--dry-run", "--json")
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != ExitCodeUpdatesAvailable {
		t.Fatalf("expected exit 100 for upgrade --dry-run, got %v", err)
	}
	var dryRes model.UpgradeResult
	if err := json.Unmarshal([]byte(out), &dryRes); err != nil {
		t.Fatalf("invalid dry-run json: %v\n%s", err, out)
	}
	if !dryRes.DryRun || dryRes.Applied || len(dryRes.Plan.DirectTargets) != 2 || len(dryRes.Plan.SkippedBlocked) == 0 || !dryRes.Plan.HasRemovals {
		t.Errorf("unexpected dry-run result: %+v", dryRes)
	}
	if liveInstallCalled {
		t.Errorf("apt-get install must not be called during --dry-run")
	}

	// 2. Live apply WITHOUT --allow-removals must refuse because fixture simulation includes Remv libssl-legacy1
	if _, _, err := runCLI("", "upgrade", "-y", "--json"); err == nil {
		t.Fatalf("expected refusal when solver proposes removals without --allow-removals")
	}
	if liveInstallCalled {
		t.Errorf("apt-get install must not be called when removal safety gate triggers")
	}

	// 3. Interactive abort ("n") with --allow-removals
	out, _, err = runCLI("n\n", "upgrade", "--allow-removals", "--no-color")
	if err != nil {
		t.Fatalf("interactive abort returned error: %v", err)
	}
	if liveInstallCalled {
		t.Errorf("apt-get install must not be called when user declines prompt")
	}
	if !bytes.Contains([]byte(out), []byte("Upgrade aborted.")) {
		t.Errorf("expected abort message in output, got:\n%s", out)
	}

	// 4. Live non-interactive upgrade -y --allow-removals --json
	out, _, err = runCLI("", "upgrade", "-y", "--allow-removals", "--json")
	if err != nil {
		t.Fatalf("live upgrade failed: %v", err)
	}
	if !liveInstallCalled {
		t.Errorf("expected apt-get install to be invoked")
	}
	var liveRes model.UpgradeResult
	if err := json.Unmarshal([]byte(out), &liveRes); err != nil {
		t.Fatalf("invalid live upgrade json: %v\n%s", err, out)
	}
	if liveRes.DryRun || !liveRes.Applied || !liveRes.Verified || !liveRes.RebootRequired || len(liveRes.RebootPkgs) != 1 || liveRes.RebootPkgs[0] != "openssl" {
		t.Errorf("unexpected live upgrade result: %+v", liveRes)
	}
}

func TestCLIUpgradeDetectsConfirmationTimeDrift(t *testing.T) {
	trackerJSON, err := os.ReadFile(filepath.Join("..", "..", "testdata", "debian-tracker.json"))
	if err != nil {
		t.Fatal(err)
	}
	dpkgOut, err := os.ReadFile(filepath.Join("..", "..", "testdata", "dpkg-query.txt"))
	if err != nil {
		t.Fatal(err)
	}
	policyOut, err := os.ReadFile(filepath.Join("..", "..", "testdata", "apt-cache-policy.txt"))
	if err != nil {
		t.Fatal(err)
	}

	simBefore := `Inst libcrypto-helper3 (1.0.2-1 Debian:12.6/stable [amd64])
Inst libssl3 [3.0.11-1~deb12u2] (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])
Inst openssl [3.0.11-1~deb12u2] (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])
`
	// While confirmation prompt is open, repo updates libcrypto-helper3 from 1.0.2-1 -> 1.0.3-1!
	simAfterDrift := `Inst libcrypto-helper3 (1.0.3-1 Debian:12.6/stable [amd64])
Inst libssl3 [3.0.11-1~deb12u2] (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])
Inst openssl [3.0.11-1~deb12u2] (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])
`

	httpClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"ETag": []string{`"v1"`}},
				Body:       io.NopCloser(bytes.NewReader(trackerJSON)),
			}, nil
		}),
	}

	cacheDir := t.TempDir()
	aptDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("cache_dir: %s\nmirrors:\n  debian: https://mock.local/debian.json\n", cacheDir)), 0o644); err != nil {
		t.Fatal(err)
	}

	simCalls := 0
	liveInstallCalled := false
	runner := &cliMockRunner{
		handlers: map[string]func(args []string) (apt.CommandResult, error){
			"dpkg":       func(args []string) (apt.CommandResult, error) { return apt.CommandResult{Stdout: "amd64\n"}, nil },
			"dpkg-query": func(args []string) (apt.CommandResult, error) { return apt.CommandResult{Stdout: string(dpkgOut)}, nil },
			"apt-mark":   func(args []string) (apt.CommandResult, error) { return apt.CommandResult{}, nil },
			"apt-cache":  func(args []string) (apt.CommandResult, error) { return apt.CommandResult{Stdout: string(policyOut)}, nil },
			"apt-get": func(args []string) (apt.CommandResult, error) {
				if len(args) > 0 && args[0] == "-s" {
					simCalls++
					if simCalls == 1 {
						return apt.CommandResult{Stdout: simBefore}, nil
					}
					return apt.CommandResult{Stdout: simAfterDrift}, nil
				}
				if len(args) > 0 && args[0] == "install" {
					liveInstallCalled = true
					return apt.CommandResult{}, nil
				}
				return apt.CommandResult{}, nil
			},
		},
	}

	runCLI := func(stdin string, args ...string) (string, string, error) {
		var stdout, stderr bytes.Buffer
		app := &App{
			Runner:         runner,
			HTTPClient:     httpClient,
			Stdout:         &stdout,
			Stderr:         &stderr,
			Stdin:          bytes.NewBufferString(stdin),
			OSReleasePath:  filepath.Join("..", "..", "testdata", "os-release-debian12"),
			APTDir:         aptDir,
			RebootFlagPath: filepath.Join(t.TempDir(), "no-reboot"),
		}
		cmd := NewRootCmd(app)
		cmd.SetArgs(append([]string{"--config", cfgPath}, args...))
		err := cmd.Execute()
		return stdout.String(), stderr.String(), err
	}

	if _, _, err := runCLI("", "sync", "--no-apt-update", "--json"); err != nil {
		t.Fatalf("sync failed: %v", err)
	}

	// User confirms "y", but solver drifted on transitive dep libcrypto-helper3 1.0.2-1 -> 1.0.3-1:
	// suture MUST fail closed without invoking live `apt-get install`!
	_, _, err = runCLI("y\n", "upgrade", "--no-color")
	if err == nil {
		t.Fatalf("expected drift error when transitive dependency changed during confirmation prompt, got nil")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("drifted while awaiting confirmation")) {
		t.Errorf("expected confirmation drift error message, got: %v", err)
	}
	if liveInstallCalled {
		t.Errorf("apt-get install MUST NOT be invoked when plan drifts during confirmation")
	}
}

func TestCLISeverityWarningForUnknownDebianFindings(t *testing.T) {
	unknownTrackerJSON := `{
		"openssl": {
			"CVE-2026-5555": {
				"description": "Issue with unassigned Debian urgency",
				"releases": {
					"bookworm": {
						"status": "resolved",
						"repositories": {"bookworm-security": "3.0.13-1~deb12u1"},
						"fixed_version": "3.0.13-1~deb12u1",
						"urgency": "not yet assigned"
					}
				}
			}
		}
	}`
	dpkgOut := "openssl\tamd64\t3.0.11-1~deb12u2\topenssl\t3.0.11-1~deb12u2\tinstall ok installed\n"
	policyOut := `openssl:
  Installed: 3.0.11-1~deb12u2
  Candidate: 3.0.13-1~deb12u1
  Version table:
     3.0.13-1~deb12u1 500
        500 http://security.debian.org/debian-security bookworm-security/main amd64 Packages
 *** 3.0.11-1~deb12u2 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
        100 /var/lib/dpkg/status
`

	httpClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"ETag": []string{`"u1"`}},
				Body:       io.NopCloser(bytes.NewReader([]byte(unknownTrackerJSON))),
			}, nil
		}),
	}

	cacheDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("cache_dir: %s\nmirrors:\n  debian: https://mock.local/debian.json\n", cacheDir)), 0o644); err != nil {
		t.Fatal(err)
	}

	runner := &cliMockRunner{
		handlers: map[string]func(args []string) (apt.CommandResult, error){
			"dpkg":       func(args []string) (apt.CommandResult, error) { return apt.CommandResult{Stdout: "amd64\n"}, nil },
			"dpkg-query": func(args []string) (apt.CommandResult, error) { return apt.CommandResult{Stdout: dpkgOut}, nil },
			"apt-mark":   func(args []string) (apt.CommandResult, error) { return apt.CommandResult{}, nil },
			"apt-cache":  func(args []string) (apt.CommandResult, error) { return apt.CommandResult{Stdout: policyOut}, nil },
		},
	}

	runCLI := func(args ...string) (string, string, error) {
		var stdout, stderr bytes.Buffer
		app := &App{
			Runner:         runner,
			HTTPClient:     httpClient,
			Stdout:         &stdout,
			Stderr:         &stderr,
			OSReleasePath:  filepath.Join("..", "..", "testdata", "os-release-debian12"),
			APTDir:         t.TempDir(),
			RebootFlagPath: filepath.Join(t.TempDir(), "no-reboot"),
		}
		cmd := NewRootCmd(app)
		cmd.SetArgs(append([]string{"--config", cfgPath}, args...))
		err := cmd.Execute()
		return stdout.String(), stderr.String(), err
	}

	if _, _, err := runCLI("sync", "--no-apt-update", "--json"); err != nil {
		t.Fatalf("sync failed: %v", err)
	}

	// 1. suture list --severity high --json warns on stderr and records excluded_unknown_severity in JSON
	out, stderr, err := runCLI("list", "--severity", "high", "--json")
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if !bytes.Contains([]byte(stderr), []byte("have 'unknown' vendor severity and were excluded by --severity high")) {
		t.Errorf("expected unknown-severity warning on stderr, got: %q", stderr)
	}
	var listRep model.ListReport
	if err := json.Unmarshal([]byte(out), &listRep); err != nil {
		t.Fatalf("stdout must remain valid JSON: %v\n%s", err, out)
	}
	if listRep.ExcludedUnknownSeverity != 1 || len(listRep.Findings) != 0 {
		t.Errorf("expected ExcludedUnknownSeverity=1 and 0 findings, got %+v", listRep)
	}

	// 2. suture upgrade --severity high --dry-run --json warns on stderr and populates plan.excluded_unknown_severity
	out, stderr, err = runCLI("upgrade", "--severity", "high", "--dry-run", "--json")
	if err != nil {
		t.Fatalf("upgrade dry-run failed: %v", err)
	}
	if !bytes.Contains([]byte(stderr), []byte("excluded by --severity high")) {
		t.Errorf("expected unknown-severity warning on stderr for upgrade, got: %q", stderr)
	}
	var upgRes model.UpgradeResult
	if err := json.Unmarshal([]byte(out), &upgRes); err != nil {
		t.Fatalf("stdout must remain valid JSON: %v\n%s", err, out)
	}
	if upgRes.Plan.ExcludedUnknownSeverity != 1 {
		t.Errorf("expected Plan.ExcludedUnknownSeverity=1, got %+v", upgRes.Plan)
	}
}
