package plan

import (
	"context"
	"testing"
	"time"

	"github.com/git-johnson/suture/internal/model"
)

type stubSimulator struct {
	changes     []model.PackageChange
	lastTargets []string
}

func (s *stubSimulator) SimulateUpgrade(_ context.Context, targets []string) ([]model.PackageChange, error) {
	s.lastTargets = append([]string(nil), targets...)
	out := make([]model.PackageChange, len(s.changes))
	copy(out, s.changes)
	return out, nil
}

func TestBuildUpgradePlanDirectTransitiveAndSkippedBlocked(t *testing.T) {
	host := model.HostInfo{DistroID: "debian", BaseDistro: "debian", Codename: "bookworm", Arch: "amd64", Tier: model.TierNative}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

	findings := []model.Finding{
		{
			Advisory: model.Advisory{ID: "CVE-2024-5535", SourcePkg: "openssl", Severity: model.SeverityHigh, FixedVersion: "3.0.13-1~deb12u1"},
			State:    model.StateFixable,
			AffectedPkgs: []model.InstalledPkg{
				{Name: "openssl", Version: "3.0.11-1~deb12u2"},
				{Name: "libssl3", Version: "3.0.11-1~deb12u2"},
			},
		},
		{
			Advisory: model.Advisory{ID: "CVE-2024-2398", SourcePkg: "curl", Severity: model.SeverityHigh, FixedVersion: "7.88.1-10+deb12u6"},
			State:    model.StateBlocked,
			BlockReason: model.BlockHeld,
			AffectedPkgs: []model.InstalledPkg{
				{Name: "curl", Version: "7.88.1-10+deb12u5", IsHeld: true},
			},
		},
		{
			Advisory: model.Advisory{ID: "CVE-2024-1234", SourcePkg: "less", Severity: model.SeverityLow, FixedVersion: "590-2.1~deb12u2"},
			State:    model.StateFixable,
			AffectedPkgs: []model.InstalledPkg{
				{Name: "less", Version: "590-2"},
			},
		},
	}

	sim := &stubSimulator{
		changes: []model.PackageChange{
			{Name: "libcrypto-helper3", ToVer: "1.0.2-1", Action: "install"},
			{Name: "libssl3", FromVer: "3.0.11-1~deb12u2", ToVer: "3.0.13-1~deb12u1", Action: "upgrade"},
			{Name: "openssl", FromVer: "3.0.11-1~deb12u2", ToVer: "3.0.13-1~deb12u1", Action: "upgrade"},
		},
	}

	// Filter to severity >= high: should include openssl (fixable), record curl (blocked), exclude less (low).
	got, err := Build(context.Background(), host, now, findings, Options{MinSeverity: model.SeverityHigh}, sim)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	if len(got.DirectTargets) != 2 || got.DirectTargets[0] != "libssl3" || got.DirectTargets[1] != "openssl" {
		t.Errorf("unexpected DirectTargets: %v", got.DirectTargets)
	}
	if len(got.ResolvedIDs) != 1 || got.ResolvedIDs[0] != "CVE-2024-5535" {
		t.Errorf("unexpected ResolvedIDs: %v", got.ResolvedIDs)
	}
	if len(got.SkippedBlocked) != 1 || got.SkippedBlocked[0].Advisory.ID != "CVE-2024-2398" {
		t.Errorf("expected CVE-2024-2398 in SkippedBlocked, got %+v", got.SkippedBlocked)
	}

	if len(got.Changes) != 3 {
		t.Fatalf("expected 3 changes, got %d", len(got.Changes))
	}
	if !got.Changes[0].Transitive || got.Changes[0].Reason != "required-dependency" || len(got.Changes[0].Resolves) != 0 {
		t.Errorf("expected libcrypto-helper3 to be transitive required-dependency with no resolves, got %+v", got.Changes[0])
	}
	if got.Changes[1].Transitive || got.Changes[1].Reason != "direct" || len(got.Changes[1].Resolves) != 1 || got.Changes[1].Resolves[0] != "CVE-2024-5535" {
		t.Errorf("expected libssl3 to be direct resolving CVE-2024-5535, got %+v", got.Changes[1])
	}
	if got.Changes[2].Transitive || got.Changes[2].Reason != "direct" || len(got.Changes[2].Resolves) != 1 || got.Changes[2].Resolves[0] != "CVE-2024-5535" {
		t.Errorf("expected openssl to be direct resolving CVE-2024-5535, got %+v", got.Changes[2])
	}
}

func TestMinimumFixedVersionSelectionAndSafetyChecks(t *testing.T) {
	host := model.HostInfo{DistroID: "ubuntu", BaseDistro: "ubuntu", Codename: "noble", Arch: "amd64", Tier: model.TierNative}
	now := time.Date(2026, 11, 28, 3, 43, 0, 0, time.UTC)

	// Models a real Ubuntu 24.04 libsqlite3-0 policy:
	//   Installed: 3.45.1-1ubuntu2.7
	//   Candidate: 3.45.1-1ubuntu2.11 (noble-updates)
	//   Also available: 3.45.1-1ubuntu2.8 (noble-security, exact fix for CVE-2026-39113)
	findings := []model.Finding{
		{
			Advisory: model.Advisory{
				ID:           "CVE-2026-39113",
				Aliases:      []string{"UBUNTU-CVE-2026-39113", "USN-8775-1"},
				SourcePkg:    "sqlite3",
				Release:      "noble",
				FixedVersion: "3.45.1-1ubuntu2.8",
				Severity:     model.SeverityMedium,
				TriageStatus: "fixed",
			},
			State: model.StateFixable,
			AffectedPkgs: []model.InstalledPkg{
				{
					Name:             "libsqlite3-0",
					Arch:             "amd64",
					Version:          "3.45.1-1ubuntu2.7",
					SourceName:       "sqlite3",
					SourceVersion:    "3.45.1-1ubuntu2.7",
					CandidateVersion: "3.45.1-1ubuntu2.11",
					IsOfficialOrigin: true,
					AvailableVersions: []model.AvailableVersion{
						{Version: "3.45.1-1ubuntu2.11", Priority: 500, IsOfficial: true, Component: "main"},
						{Version: "3.45.1-1ubuntu2.8", Priority: 500, IsOfficial: true, Component: "main"},
						{Version: "3.45.1-1ubuntu2", Priority: 500, IsOfficial: true, Component: "main"},
					},
				},
			},
		},
	}

	// Default minimum-change policy must select exact fixed security version 3.45.1-1ubuntu2.8.
	simMin := &stubSimulator{
		changes: []model.PackageChange{
			{Name: "libsqlite3-0", FromVer: "3.45.1-1ubuntu2.7", ToVer: "3.45.1-1ubuntu2.8", Action: "upgrade"},
		},
	}
	planMin, err := Build(context.Background(), host, now, findings, Options{CVEs: []string{"CVE-2026-39113"}}, simMin)
	if err != nil {
		t.Fatalf("Build(minimum) failed: %v", err)
	}
	if planMin.VersionPolicy != VersionPolicyMinimum {
		t.Errorf("VersionPolicy=%q, want minimum", planMin.VersionPolicy)
	}
	wantTarget := "libsqlite3-0:amd64=3.45.1-1ubuntu2.8"
	if len(planMin.DirectTargets) != 1 || planMin.DirectTargets[0] != wantTarget {
		t.Errorf("DirectTargets=%v, want [%s]", planMin.DirectTargets, wantTarget)
	}
	if len(simMin.lastTargets) != 1 || simMin.lastTargets[0] != wantTarget {
		t.Errorf("simulator called with %v, want [%s]", simMin.lastTargets, wantTarget)
	}
	if len(planMin.SafetyWarnings) != 0 || planMin.HasRemovals {
		t.Errorf("expected zero safety warnings, got warnings=%v hasRemovals=%v", planMin.SafetyWarnings, planMin.HasRemovals)
	}

	// Explicit --latest policy selects CandidateVersion 3.45.1-1ubuntu2.11.
	simLatest := &stubSimulator{
		changes: []model.PackageChange{
			{Name: "libsqlite3-0", FromVer: "3.45.1-1ubuntu2.7", ToVer: "3.45.1-1ubuntu2.11", Action: "upgrade"},
		},
	}
	planLatest, err := Build(context.Background(), host, now, findings, Options{CVEs: []string{"CVE-2026-39113"}, UseLatest: true}, simLatest)
	if err != nil {
		t.Fatalf("Build(latest) failed: %v", err)
	}
	wantLatest := "libsqlite3-0:amd64=3.45.1-1ubuntu2.11"
	if len(planLatest.DirectTargets) != 1 || planLatest.DirectTargets[0] != wantLatest {
		t.Errorf("DirectTargets(latest)=%v, want [%s]", planLatest.DirectTargets, wantLatest)
	}

	// Safety check: unexpected version + removal must populate HasRemovals and SafetyWarnings.
	simRisky := &stubSimulator{
		changes: []model.PackageChange{
			{Name: "libsqlite3-0", FromVer: "3.45.1-1ubuntu2.7", ToVer: "3.45.1-1ubuntu2.11", Action: "upgrade"},
			{Name: "old-conflict-pkg", FromVer: "1.0-1", Action: "remove"},
		},
	}
	planRisky, err := Build(context.Background(), host, now, findings, Options{CVEs: []string{"CVE-2026-39113"}}, simRisky)
	if err != nil {
		t.Fatalf("Build(risky) failed: %v", err)
	}
	if !planRisky.HasRemovals || len(planRisky.SafetyWarnings) != 2 {
		t.Errorf("expected HasRemovals=true and 2 safety warnings (removal + version mismatch), got hasRemovals=%v warnings=%v", planRisky.HasRemovals, planRisky.SafetyWarnings)
	}
}

func TestBoundTargetsDiffChangesAndVerifyApplied(t *testing.T) {
	reviewed := model.UpgradePlan{
		DirectTargets: []string{"suture-race=1.0-2"},
		ResolvedIDs:   []string{"CVE-2099-99005"},
		Changes: []model.PackageChange{
			{Name: "suture-race", Arch: "all", FromVer: "1.0-1", ToVer: "1.0-2", Action: "upgrade", Transitive: false, Reason: "direct"},
			{Name: "suture-race-dep", Arch: "all", ToVer: "1.0-1", Action: "install", Transitive: true, Reason: "required-dependency"},
		},
	}

	specs, hasNew, autoPkgs := BoundTargets(reviewed)
	if !hasNew {
		t.Errorf("expected hasNewInstalls=true")
	}
	if len(specs) != 2 || specs[0] != "suture-race-dep=1.0-1" || specs[1] != "suture-race=1.0-2" {
		t.Errorf("unexpected bound specs: %v", specs)
	}
	if len(autoPkgs) != 1 || autoPkgs[0] != "suture-race-dep" {
		t.Errorf("unexpected autoMarkPkgs: %v", autoPkgs)
	}

	// Identical fresh simulation -> zero drift
	if drifts := DiffChanges(reviewed.Changes, reviewed.Changes); len(drifts) != 0 {
		t.Errorf("expected no drift for identical changes, got %v", drifts)
	}

	// Transitive dependency version drifted from 1.0-1 -> 1.0-2 -> must detect drift!
	drifted := []model.PackageChange{
		{Name: "suture-race", Arch: "all", FromVer: "1.0-1", ToVer: "1.0-2", Action: "upgrade"},
		{Name: "suture-race-dep", Arch: "all", ToVer: "1.0-2", Action: "install"},
	}
	drifts := DiffChanges(reviewed.Changes, drifted)
	if len(drifts) != 1 {
		t.Errorf("expected 1 drift for transitive dep version change, got %v", drifts)
	}

	// VerifyApplied passes when post-apply dpkg matches exactly and targeted CVE cleared
	postOK := []model.InstalledPkg{
		{Name: "suture-race", Arch: "all", Version: "1.0-2"},
		{Name: "suture-race-dep", Arch: "all", Version: "1.0-1"},
	}
	if issues := VerifyApplied(reviewed, postOK, nil); len(issues) != 0 {
		t.Errorf("expected zero verification issues, got %v", issues)
	}

	// VerifyApplied fails when transitive dep installed wrong version (1.0-2 instead of 1.0-1)
	postWrong := []model.InstalledPkg{
		{Name: "suture-race", Arch: "all", Version: "1.0-2"},
		{Name: "suture-race-dep", Arch: "all", Version: "1.0-2"},
	}
	if issues := VerifyApplied(reviewed, postWrong, nil); len(issues) != 1 {
		t.Errorf("expected 1 post-apply verification mismatch, got %v", issues)
	}
}

func TestBinarySourceEpochMismatchSelectsPatchedBinaryVersion(t *testing.T) {
	host := model.HostInfo{DistroID: "ubuntu", BaseDistro: "ubuntu", Codename: "noble", Arch: "arm64", Tier: model.TierNative}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// bsdutils carries epoch 1: (1:2.39.3-9ubuntu6 -> 1:2.39.3-9ubuntu6.6) while its source
	// util-linux has epoch 0 (2.39.3-9ubuntu6 -> 2.39.3-9ubuntu6.6).
	findings := []model.Finding{
		{
			Advisory: model.Advisory{
				ID: "CVE-2026-53612", SourcePkg: "util-linux", Release: "noble",
				FixedVersion: "2.39.3-9ubuntu6.6", Severity: model.SeverityMedium, TriageStatus: "fixed",
			},
			State: model.StateFixable,
			AffectedPkgs: []model.InstalledPkg{
				{
					Name: "bsdutils", Arch: "arm64", Version: "1:2.39.3-9ubuntu6",
					SourceName: "util-linux", SourceVersion: "2.39.3-9ubuntu6",
					CandidateVersion: "1:2.39.3-9ubuntu6.7", IsOfficialOrigin: true,
					AvailableVersions: []model.AvailableVersion{
						{Version: "1:2.39.3-9ubuntu6.7", Priority: 500, IsOfficial: true},
						{Version: "1:2.39.3-9ubuntu6.6", Priority: 500, IsOfficial: true},
						{Version: "1:2.39.3-9ubuntu6", Priority: 500, IsOfficial: true},
					},
				},
			},
		},
	}

	sim := &stubSimulator{
		changes: []model.PackageChange{
			{Name: "bsdutils", Arch: "arm64", FromVer: "1:2.39.3-9ubuntu6", ToVer: "1:2.39.3-9ubuntu6.6", Action: "upgrade"},
		},
	}

	got, err := Build(context.Background(), host, now, findings, Options{CVEs: []string{"CVE-2026-53612"}}, sim)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	want := "bsdutils:arm64=1:2.39.3-9ubuntu6.6"
	if len(got.DirectTargets) != 1 || got.DirectTargets[0] != want {
		t.Fatalf("DirectTargets=%v, want [%s]", got.DirectTargets, want)
	}
	if len(got.SafetyWarnings) != 0 {
		t.Errorf("expected zero safety warnings, got %v", got.SafetyWarnings)
	}
}
