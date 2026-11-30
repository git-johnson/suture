package apt

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type recordingRunner struct {
	lastName string
	lastArgs []string
	lastOpts RunOptions
	stdout   string
}

func (r *recordingRunner) Run(ctx context.Context, name string, args ...string) (CommandResult, error) {
	return r.RunWithOptions(ctx, RunOptions{}, name, args...)
}

func (r *recordingRunner) RunWithOptions(_ context.Context, opts RunOptions, name string, args ...string) (CommandResult, error) {
	r.lastName = name
	r.lastArgs = append([]string(nil), args...)
	r.lastOpts = opts
	return CommandResult{Stdout: r.stdout}, nil
}

func TestParseSimulationOutputAndExecute(t *testing.T) {
	simFixture, err := os.ReadFile(filepath.Join("..", "..", "testdata", "apt-get-simulate.txt"))
	if err != nil {
		t.Fatal(err)
	}

	runner := &recordingRunner{stdout: string(simFixture)}
	exec := NewExecutor(runner)

	changes, err := exec.SimulateUpgrade(context.Background(), []string{"libssl3", "openssl"})
	if err != nil {
		t.Fatalf("SimulateUpgrade failed: %v", err)
	}

	wantSimArgs := []string{"-s", "-o", "Debug::NoLocking=true", "install", "--only-upgrade", "--no-install-recommends", "libssl3", "openssl"}
	if runner.lastName != "apt-get" || !reflect.DeepEqual(runner.lastArgs, wantSimArgs) {
		t.Errorf("unexpected sim command: %s %v", runner.lastName, runner.lastArgs)
	}

	if len(changes) != 4 {
		t.Fatalf("got %d changes, want 4: %+v", len(changes), changes)
	}

	// 0: Remv libssl-legacy1
	if changes[0].Name != "libssl-legacy1" || changes[0].Action != "remove" || changes[0].FromVer != "3.0.11-1~deb12u2" {
		t.Errorf("unexpected change[0]: %+v", changes[0])
	}
	// 1: Inst libcrypto-helper3 (new install, amd64)
	if changes[1].Name != "libcrypto-helper3" || changes[1].Arch != "amd64" || changes[1].Action != "install" || changes[1].FromVer != "" || changes[1].ToVer != "1.0.2-1" {
		t.Errorf("unexpected change[1]: %+v", changes[1])
	}
	// 2: Inst libssl3 (upgrade, amd64)
	if changes[2].Name != "libssl3" || changes[2].Arch != "amd64" || changes[2].Action != "upgrade" || changes[2].FromVer != "3.0.11-1~deb12u2" || changes[2].ToVer != "3.0.13-1~deb12u1" {
		t.Errorf("unexpected change[2]: %+v", changes[2])
	}
	// 3: Inst openssl (upgrade, amd64)
	if changes[3].Name != "openssl" || changes[3].Arch != "amd64" || changes[3].Action != "upgrade" {
		t.Errorf("unexpected change[3]: %+v", changes[3])
	}

	// Test live execution arguments: upgrades-only enforces --only-upgrade --no-install-recommends --no-remove
	if err := exec.ExecuteUpgrade(context.Background(), []string{"libssl3:amd64=3.0.13-1~deb12u1", "openssl:amd64=3.0.13-1~deb12u1"}, UpgradeExecOptions{NonInteractive: true}); err != nil {
		t.Fatalf("ExecuteUpgrade failed: %v", err)
	}
	wantExecArgs := []string{"install", "--only-upgrade", "--no-install-recommends", "--no-remove", "-y", "libssl3:amd64=3.0.13-1~deb12u1", "openssl:amd64=3.0.13-1~deb12u1"}
	if runner.lastName != "apt-get" || !reflect.DeepEqual(runner.lastArgs, wantExecArgs) {
		t.Errorf("unexpected exec command: %s %v", runner.lastName, runner.lastArgs)
	}
	if !reflect.DeepEqual(runner.lastOpts.Env, []string{"DEBIAN_FRONTEND=noninteractive"}) {
		t.Errorf("expected DEBIAN_FRONTEND=noninteractive env, got %v", runner.lastOpts.Env)
	}

	// Test live execution with bound new transitive installs + AllowRemovals omits --only-upgrade and --no-remove
	if err := exec.ExecuteUpgrade(context.Background(), []string{"suture-target=1.0-2", "suture-dep=1.0-1"}, UpgradeExecOptions{
		NonInteractive: true,
		HasNewInstalls: true,
		AllowRemovals:  false,
	}); err != nil {
		t.Fatalf("ExecuteUpgrade(HasNewInstalls) failed: %v", err)
	}
	wantBoundArgs := []string{"install", "--no-install-recommends", "--no-remove", "-y", "suture-target=1.0-2", "suture-dep=1.0-1"}
	if runner.lastName != "apt-get" || !reflect.DeepEqual(runner.lastArgs, wantBoundArgs) {
		t.Errorf("unexpected bound exec command: %s %v", runner.lastName, runner.lastArgs)
	}

	// Test reboot-required detection
	tmp := t.TempDir()
	flagPath := filepath.Join(tmp, "reboot-required")
	pkgsPath := filepath.Join(tmp, "reboot-required.pkgs")
	exec.RebootFlagPath = flagPath
	exec.RebootPkgsPath = pkgsPath

	req, _ := exec.CheckRebootRequired()
	if req {
		t.Errorf("expected RebootRequired=false before flag exists")
	}
	_ = os.WriteFile(flagPath, []byte("*** System restart required ***\n"), 0o644)
	_ = os.WriteFile(pkgsPath, []byte("linux-image-6.1.0-21-amd64\nopenssl\nopenssl\n"), 0o644)

	req, pkgs := exec.CheckRebootRequired()
	if !req || !reflect.DeepEqual(pkgs, []string{"linux-image-6.1.0-21-amd64", "openssl"}) {
		t.Errorf("unexpected reboot check: req=%v pkgs=%v", req, pkgs)
	}
}
