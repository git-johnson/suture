package apt

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/git-johnson/suture/internal/model"
)

type mockRunner struct {
	handlers   map[string]func(args []string) (CommandResult, error)
	policyCall int
}

func (m *mockRunner) Run(_ context.Context, name string, args ...string) (CommandResult, error) {
	if name == "apt-cache" && len(args) > 0 && args[0] == "policy" {
		m.policyCall++
	}
	if fn, ok := m.handlers[name]; ok {
		return fn(args)
	}
	return CommandResult{}, fmt.Errorf("unexpected command %s %v", name, args)
}

func (m *mockRunner) RunWithOptions(ctx context.Context, _ RunOptions, name string, args ...string) (CommandResult, error) {
	return m.Run(ctx, name, args...)
}

func TestInventoryCollectFromFixtures(t *testing.T) {
	dpkgData, err := os.ReadFile(filepath.Join("..", "..", "testdata", "dpkg-query.txt"))
	if err != nil {
		t.Fatal(err)
	}
	policyData, err := os.ReadFile(filepath.Join("..", "..", "testdata", "apt-cache-policy.txt"))
	if err != nil {
		t.Fatal(err)
	}

	runner := &mockRunner{
		handlers: map[string]func(args []string) (CommandResult, error){
			"dpkg-query": func(args []string) (CommandResult, error) {
				return CommandResult{Stdout: string(dpkgData)}, nil
			},
			"apt-mark": func(args []string) (CommandResult, error) {
				return CommandResult{Stdout: "zlib1g\n"}, nil
			},
			"apt-cache": func(args []string) (CommandResult, error) {
				return CommandResult{Stdout: string(policyData)}, nil
			},
		},
	}

	collector := NewInventoryCollector(runner, nil)
	collector.BatchSize = 3 // Verify batching triggers multiple calls for 7 installed packages.

	hostInfo := model.HostInfo{
		DistroID:   "debian",
		BaseDistro: "debian",
		Codename:   "bookworm",
		Arch:       "amd64",
		Tier:       model.TierNative,
	}

	pkgs, err := collector.Collect(context.Background(), hostInfo)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}

	// removed-pkg (deinstall ok config-files) must be filtered out -> 7 installed packages.
	if len(pkgs) != 7 {
		t.Fatalf("got %d packages, want 7", len(pkgs))
	}
	if runner.policyCall != 3 {
		t.Errorf("apt-cache policy called %d times, want 3 (batch size 3 for 7 pkgs)", runner.policyCall)
	}

	byName := make(map[string]model.InstalledPkg, len(pkgs))
	for _, p := range pkgs {
		byName[p.Name] = p
	}

	// openssl: official Debian origin, candidate 3.0.13-1~deb12u1
	ossl := byName["openssl"]
	if !ossl.IsOfficialOrigin || ossl.CandidateOrigin != "Debian" || ossl.CandidateVersion != "3.0.13-1~deb12u1" {
		t.Errorf("unexpected openssl pkg: %+v", ossl)
	}

	// curl: phased 30%
	curlPkg := byName["curl"]
	if curlPkg.PhasedPercent != 30 || !curlPkg.IsOfficialOrigin {
		t.Errorf("expected curl PhasedPercent=30 and official origin, got %+v", curlPkg)
	}

	// libcurl4: pinned at 7.88.1-10+deb12u5
	libcurl := byName["libcurl4"]
	if !libcurl.IsPinned || libcurl.CandidateVersion != "7.88.1-10+deb12u5" {
		t.Errorf("expected libcurl4 pinned, got %+v", libcurl)
	}

	// docker-ce: third-party origin
	dockerPkg := byName["docker-ce"]
	if dockerPkg.IsOfficialOrigin || dockerPkg.CandidateOrigin != "download.docker.com" {
		t.Errorf("expected docker-ce untracked from download.docker.com, got %+v", dockerPkg)
	}

	// zlib1g: held and source name is zlib
	zlibPkg := byName["zlib1g"]
	if !zlibPkg.IsHeld || zlibPkg.SourceName != "zlib" {
		t.Errorf("expected zlib1g held with source zlib, got %+v", zlibPkg)
	}

	// custom-local: empty source defaults to package name and local untracked origin
	customPkg := byName["custom-local"]
	if customPkg.SourceName != "custom-local" || customPkg.SourceVersion != "0.1.0" || customPkg.IsOfficialOrigin || customPkg.CandidateOrigin != "local" {
		t.Errorf("unexpected custom-local pkg: %+v", customPkg)
	}
}
