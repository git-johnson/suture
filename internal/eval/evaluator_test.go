package eval

import (
	"testing"

	"github.com/git-johnson/suture/internal/model"
)

func TestEvaluateVersionMathAndClassification(t *testing.T) {
	debianHost := model.HostInfo{
		DistroID:   "debian",
		BaseDistro: "debian",
		Codename:   "bookworm",
		Arch:       "amd64",
		Tier:       model.TierNative,
	}
	ubuntuNoESM := model.HostInfo{
		DistroID:       "ubuntu",
		BaseDistro:     "ubuntu",
		Codename:       "noble",
		Arch:           "amd64",
		Tier:           model.TierNative,
		ProESMAttached: false,
	}
	ubuntuWithESM := ubuntuNoESM
	ubuntuWithESM.ProESMAttached = true

	tests := []struct {
		name         string
		host         model.HostInfo
		pkg          model.InstalledPkg
		adv          model.Advisory
		wantFound    bool
		wantState    model.FindingState
		wantReason   model.BlockReason
	}{
		{
			name: "epoch beats higher upstream number (already patched)",
			host: debianHost,
			pkg: model.InstalledPkg{
				Name: "pkg", SourceName: "pkg", Version: "1:1.2-3", SourceVersion: "1:1.2-3",
				CandidateVersion: "1:1.2-3", IsOfficialOrigin: true,
			},
			adv: model.Advisory{
				ID: "CVE-2024-0010", SourcePkg: "pkg", Release: "bookworm",
				FixedVersion: "9.9-1", Severity: model.SeverityHigh, TriageStatus: "fixed",
			},
			wantFound: false,
		},
		{
			name: "epoch upgrade needed (0:9.9-1 < 1:1.2-3)",
			host: debianHost,
			pkg: model.InstalledPkg{
				Name: "pkg", SourceName: "pkg", Version: "9.9-1", SourceVersion: "9.9-1",
				CandidateVersion: "1:1.2-3", IsOfficialOrigin: true,
			},
			adv: model.Advisory{
				ID: "CVE-2024-0011", SourcePkg: "pkg", Release: "bookworm",
				FixedVersion: "1:1.2-3", Severity: model.SeverityHigh, TriageStatus: "fixed",
			},
			wantFound: true, wantState: model.StateFixable, wantReason: model.BlockNone,
		},
		{
			name: "tilde pre-release sorts before release (2.0~rc1-1 < 2.0-1)",
			host: debianHost,
			pkg: model.InstalledPkg{
				Name: "pkg", SourceName: "pkg", Version: "2.0~rc1-1", SourceVersion: "2.0~rc1-1",
				CandidateVersion: "2.0-1", IsOfficialOrigin: true,
			},
			adv: model.Advisory{
				ID: "CVE-2024-0012", SourcePkg: "pkg", Release: "bookworm",
				FixedVersion: "2.0-1", Severity: model.SeverityMedium, TriageStatus: "fixed",
			},
			wantFound: true, wantState: model.StateFixable, wantReason: model.BlockNone,
		},
		{
			name: "security suffix +deb12u2 >= +deb12u1 (patched)",
			host: debianHost,
			pkg: model.InstalledPkg{
				Name: "curl", SourceName: "curl", Version: "7.88.1-10+deb12u2", SourceVersion: "7.88.1-10+deb12u2",
				CandidateVersion: "7.88.1-10+deb12u2", IsOfficialOrigin: true,
			},
			adv: model.Advisory{
				ID: "CVE-2024-0013", SourcePkg: "curl", Release: "bookworm",
				FixedVersion: "7.88.1-10+deb12u1", Severity: model.SeverityHigh, TriageStatus: "fixed",
			},
			wantFound: false,
		},
		{
			name: "ubuntu +esm1 fixable when ESM attached",
			host: ubuntuWithESM,
			pkg: model.InstalledPkg{
				Name: "openssl", SourceName: "openssl", Version: "3.0.13-0ubuntu3", SourceVersion: "3.0.13-0ubuntu3",
				CandidateVersion: "3.0.13-0ubuntu3+esm1", IsOfficialOrigin: true,
			},
			adv: model.Advisory{
				ID: "CVE-2024-0014", SourcePkg: "openssl", Release: "noble",
				FixedVersion: "3.0.13-0ubuntu3+esm1", Severity: model.SeverityCritical, TriageStatus: "fixed",
				RequiresPro: true, Pocket: "esm-infra",
			},
			wantFound: true, wantState: model.StateFixable, wantReason: model.BlockNone,
		},
		{
			name: "ubuntu ESM blocked when Pro not attached",
			host: ubuntuNoESM,
			pkg: model.InstalledPkg{
				Name: "openssl", SourceName: "openssl", Version: "3.0.13-0ubuntu3", SourceVersion: "3.0.13-0ubuntu3",
				CandidateVersion: "3.0.13-0ubuntu3", IsOfficialOrigin: true,
			},
			adv: model.Advisory{
				ID: "CVE-2024-0014", SourcePkg: "openssl", Release: "noble",
				FixedVersion: "3.0.13-0ubuntu3+esm1", Severity: model.SeverityCritical, TriageStatus: "fixed",
				RequiresPro: true, Pocket: "esm-infra",
			},
			wantFound: true, wantState: model.StateBlocked, wantReason: model.BlockUbuntuPro,
		},
		{
			name: "held package blocked with apt-hold",
			host: debianHost,
			pkg: model.InstalledPkg{
				Name: "openssl", SourceName: "openssl", Version: "3.0.11-1~deb12u2", SourceVersion: "3.0.11-1~deb12u2",
				CandidateVersion: "3.0.13-1~deb12u1", IsOfficialOrigin: true, IsHeld: true,
			},
			adv: model.Advisory{
				ID: "CVE-2024-5535", SourcePkg: "openssl", Release: "bookworm",
				FixedVersion: "3.0.13-1~deb12u1", Severity: model.SeverityHigh, TriageStatus: "fixed",
			},
			wantFound: true, wantState: model.StateBlocked, wantReason: model.BlockHeld,
		},
		{
			name: "phased update blocked with phased-update",
			host: ubuntuNoESM,
			pkg: model.InstalledPkg{
				Name: "curl", SourceName: "curl", Version: "8.5.0-2ubuntu10.1", SourceVersion: "8.5.0-2ubuntu10.1",
				CandidateVersion: "8.5.0-2ubuntu10.2", IsOfficialOrigin: true, PhasedPercent: 20,
			},
			adv: model.Advisory{
				ID: "CVE-2024-2398", SourcePkg: "curl", Release: "noble",
				FixedVersion: "8.5.0-2ubuntu10.2", Severity: model.SeverityMedium, TriageStatus: "fixed",
			},
			wantFound: true, wantState: model.StateBlocked, wantReason: model.BlockPhased,
		},
		{
			name: "pinned candidate below fix blocked with apt-pin",
			host: debianHost,
			pkg: model.InstalledPkg{
				Name: "libcurl4", SourceName: "curl", Version: "7.88.1-10+deb12u5", SourceVersion: "7.88.1-10+deb12u5",
				CandidateVersion: "7.88.1-10+deb12u5", IsOfficialOrigin: true, IsPinned: true,
				PolicyVersions: []string{"7.88.1-10+deb12u6", "7.88.1-10+deb12u5"},
			},
			adv: model.Advisory{
				ID: "CVE-2024-2398", SourcePkg: "curl", Release: "bookworm",
				FixedVersion: "7.88.1-10+deb12u6", Severity: model.SeverityMedium, TriageStatus: "fixed",
			},
			wantFound: true, wantState: model.StateBlocked, wantReason: model.BlockPinned,
		},
		{
			name: "stale repo candidate below fix blocked with candidate-below-fix",
			host: debianHost,
			pkg: model.InstalledPkg{
				Name: "openssl", SourceName: "openssl", Version: "3.0.11-1~deb12u2", SourceVersion: "3.0.11-1~deb12u2",
				CandidateVersion: "3.0.11-1~deb12u2", IsOfficialOrigin: true,
				PolicyVersions: []string{"3.0.11-1~deb12u2"},
			},
			adv: model.Advisory{
				ID: "CVE-2024-5535", SourcePkg: "openssl", Release: "bookworm",
				FixedVersion: "3.0.13-1~deb12u1", Severity: model.SeverityHigh, TriageStatus: "fixed",
			},
			wantFound: true, wantState: model.StateBlocked, wantReason: model.BlockRepoStale,
		},
		{
			name: "no-dsa / postponed triage classified as unfixed",
			host: debianHost,
			pkg: model.InstalledPkg{
				Name: "zlib1g", SourceName: "zlib", Version: "1:1.2.13.dfsg-1", SourceVersion: "1:1.2.13.dfsg-1",
				CandidateVersion: "1:1.2.13.dfsg-1", IsOfficialOrigin: true,
			},
			adv: model.Advisory{
				ID: "CVE-2023-45853", SourcePkg: "zlib", Release: "bookworm",
				FixedVersion: "", Severity: model.SeverityMedium, TriageStatus: "postponed",
			},
			wantFound: true, wantState: model.StateUnfixed, wantReason: model.BlockNone,
		},
		{
			name: "third-party package classified as untracked",
			host: debianHost,
			pkg: model.InstalledPkg{
				Name: "docker-ce", SourceName: "docker-ce", Version: "5:26.1.3-1~debian.12~bookworm",
				SourceVersion: "5:26.1.3-1~debian.12~bookworm", CandidateOrigin: "download.docker.com",
				IsOfficialOrigin: false,
			},
			adv: model.Advisory{
				ID: "CVE-2024-9999", SourcePkg: "docker-ce", Release: "bookworm",
				FixedVersion: "5:27.0.0-1", Severity: model.SeverityHigh, TriageStatus: "fixed",
			},
			wantFound: true, wantState: model.StateUntracked, wantReason: model.BlockNone,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := Evaluate(tc.host, []model.InstalledPkg{tc.pkg}, []model.Advisory{tc.adv})
			if !tc.wantFound {
				if len(res.Findings) != 0 {
					t.Fatalf("expected no findings, got %+v", res.Findings)
				}
				return
			}
			if len(res.Findings) != 1 {
				t.Fatalf("expected 1 finding, got %d (%+v)", len(res.Findings), res.Findings)
			}
			got := res.Findings[0]
			if got.State != tc.wantState || got.BlockReason != tc.wantReason {
				t.Errorf("got state=%q reason=%q, want state=%q reason=%q",
					got.State, got.BlockReason, tc.wantState, tc.wantReason)
			}
		})
	}
}

func TestEvaluateBootedKernelAndESMAppsPocketRefinement(t *testing.T) {
	t.Run("booted old kernel while fixed kernel is installed on disk -> reboot-required", func(t *testing.T) {
		host := model.HostInfo{
			DistroID:      "ubuntu",
			BaseDistro:    "ubuntu",
			Codename:      "noble",
			Arch:          "amd64",
			KernelRelease: "6.8.0-149-generic",
			Tier:          model.TierNative,
		}
		pkgs := []model.InstalledPkg{
			{
				Name: "linux-image-6.8.0-149-generic", Arch: "amd64", Version: "6.8.0-149.149",
				SourceName: "linux", SourceVersion: "6.8.0-149.149",
				CandidateVersion: "6.8.0-149.149", IsOfficialOrigin: true,
			},
			{
				Name: "linux-image-6.8.0-151-generic", Arch: "amd64", Version: "6.8.0-151.151",
				SourceName: "linux", SourceVersion: "6.8.0-151.151",
				CandidateVersion: "6.8.0-151.151", IsOfficialOrigin: true,
			},
		}
		advs := []model.Advisory{
			{
				ID: "CVE-2024-14040", SourcePkg: "linux", Release: "noble",
				FixedVersion: "6.8.0-151.151", Severity: model.SeverityHigh, TriageStatus: "fixed",
			},
		}

		res := Evaluate(host, pkgs, advs)
		if len(res.Findings) != 1 {
			t.Fatalf("expected 1 finding, got %d (%+v)", len(res.Findings), res.Findings)
		}
		f := res.Findings[0]
		if f.State != model.StateBlocked || f.BlockReason != model.BlockRebootRequired {
			t.Errorf("got state=%q reason=%q, want blocked/reboot-required", f.State, f.BlockReason)
		}
		if len(f.AffectedPkgs) != 1 || f.AffectedPkgs[0].Name != "linux-image-6.8.0-149-generic" {
			t.Errorf("expected booted kernel pkg in AffectedPkgs, got %+v", f.AffectedPkgs)
		}
	})

	t.Run("booted fixed kernel with leftover older image on disk -> already patched", func(t *testing.T) {
		host := model.HostInfo{
			DistroID:      "ubuntu",
			BaseDistro:    "ubuntu",
			Codename:      "noble",
			Arch:          "amd64",
			KernelRelease: "6.8.0-151-generic",
			Tier:          model.TierNative,
		}
		pkgs := []model.InstalledPkg{
			{
				Name: "linux-image-6.8.0-149-generic", Arch: "amd64", Version: "6.8.0-149.149",
				SourceName: "linux", SourceVersion: "6.8.0-149.149",
				CandidateVersion: "6.8.0-149.149", IsOfficialOrigin: true,
			},
			{
				Name: "linux-image-6.8.0-151-generic", Arch: "amd64", Version: "6.8.0-151.151",
				SourceName: "linux", SourceVersion: "6.8.0-151.151",
				CandidateVersion: "6.8.0-151.151", IsOfficialOrigin: true,
			},
		}
		advs := []model.Advisory{
			{
				ID: "CVE-2024-14040", SourcePkg: "linux", Release: "noble",
				FixedVersion: "6.8.0-151.151", Severity: model.SeverityHigh, TriageStatus: "fixed",
			},
		}

		res := Evaluate(host, pkgs, advs)
		if len(res.Findings) != 0 {
			t.Fatalf("expected 0 findings when running kernel is already fixed, got %+v", res.Findings)
		}
	})

	t.Run("universe package refines generic Ubuntu Pro pocket to esm-apps", func(t *testing.T) {
		host := model.HostInfo{
			DistroID:       "ubuntu",
			BaseDistro:     "ubuntu",
			Codename:       "noble",
			Arch:           "amd64",
			Tier:           model.TierNative,
			ProESMAttached: true,
			ProESMInfra:    true,
			ProESMApps:     false, // Only esm-infra attached, NOT esm-apps!
		}
		pkgs := []model.InstalledPkg{
			{
				Name: "python3-pip-whl", Arch: "all", Version: "24.0+dfsg-1ubuntu1.3",
				SourceName: "python-pip", SourceVersion: "24.0+dfsg-1ubuntu1.3",
				CandidateVersion: "24.0+dfsg-1ubuntu1.3", Component: "universe", IsOfficialOrigin: true,
			},
		}
		advs := []model.Advisory{
			{
				ID: "CVE-2025-66471", SourcePkg: "python-pip", Release: "noble",
				FixedVersion: "24.0+dfsg-1ubuntu1.3+esm3", Severity: model.SeverityHigh,
				TriageStatus: "fixed", RequiresPro: true, Pocket: "esm",
			},
		}

		res := Evaluate(host, pkgs, advs)
		if len(res.Findings) != 1 {
			t.Fatalf("expected 1 finding, got %d", len(res.Findings))
		}
		f := res.Findings[0]
		if f.Advisory.Pocket != "esm-apps" {
			t.Errorf("expected pocket refined to esm-apps for universe package, got %q", f.Advisory.Pocket)
		}
		if f.State != model.StateBlocked || f.BlockReason != model.BlockUbuntuPro {
			t.Errorf("expected blocked/requires-ubuntu-pro when only esm-infra is attached, got %q/%q", f.State, f.BlockReason)
		}
	})

	t.Run("FIPS-only advisory does not trigger false findings on non-FIPS host, while standard fixable track succeeds", func(t *testing.T) {
		advs := []model.Advisory{
			{
				ID: "CVE-2026-41989", Aliases: []string{"USN-8319-1"}, SourcePkg: "libgcrypt20", Release: "noble",
				FixedVersion: "1.10.3-2ubuntu0.1", Severity: model.SeverityMedium, TriageStatus: "fixed",
				RequiresPro: false, Pocket: "security",
			},
			{
				ID: "CVE-2026-41989", Aliases: []string{"USN-8319-1"}, SourcePkg: "libgcrypt20", Release: "noble",
				FixedVersion: "1.12.0-2ubuntu0.1~Fips1~rc11", Severity: model.SeverityMedium, TriageStatus: "fixed",
				RequiresPro: true, Pocket: "fips-updates",
			},
			{
				ID: "CVE-2026-41990", SourcePkg: "libgcrypt20", Release: "noble",
				FixedVersion: "1.12.0-2ubuntu0.1~Fips1~rc11", Severity: model.SeverityMedium, TriageStatus: "fixed",
				RequiresPro: true, Pocket: "fips-updates",
			},
		}

		nonFIPSHost := model.HostInfo{DistroID: "ubuntu", BaseDistro: "ubuntu", Codename: "noble", Arch: "amd64", Tier: model.TierNative}

		// 1. Live patched non-FIPS host (1.10.3-2ubuntu0.2) -> 0 findings!
		patchedPkg := model.InstalledPkg{
			Name: "libgcrypt20", Arch: "amd64", Version: "1.10.3-2ubuntu0.2",
			SourceName: "libgcrypt20", SourceVersion: "1.10.3-2ubuntu0.2",
			CandidateVersion: "1.10.3-2ubuntu0.2", Component: "main", IsOfficialOrigin: true,
		}
		resPatched := Evaluate(nonFIPSHost, []model.InstalledPkg{patchedPkg}, advs)
		if len(resPatched.Findings) != 0 {
			t.Fatalf("expected 0 findings on patched non-FIPS host, got %+v", resPatched.Findings)
		}

		// 2. Pre-fix non-FIPS host (1.10.3-2build1, candidate 1.10.3-2ubuntu0.2) -> CVE-2026-41989 fixable, CVE-2026-41990 skipped!
		preFixPkg := model.InstalledPkg{
			Name: "libgcrypt20", Arch: "amd64", Version: "1.10.3-2build1",
			SourceName: "libgcrypt20", SourceVersion: "1.10.3-2build1",
			CandidateVersion: "1.10.3-2ubuntu0.2", Component: "main", IsOfficialOrigin: true,
			AvailableVersions: []model.AvailableVersion{
				{Version: "1.10.3-2ubuntu0.2", Priority: 500, IsOfficial: true, Component: "main"},
				{Version: "1.10.3-2build1", Priority: 500, IsOfficial: true, Component: "main"},
			},
		}
		resPreFix := Evaluate(nonFIPSHost, []model.InstalledPkg{preFixPkg}, advs)
		if len(resPreFix.Findings) != 1 || resPreFix.Findings[0].Advisory.ID != "CVE-2026-41989" || resPreFix.Findings[0].State != model.StateFixable {
			t.Fatalf("expected only CVE-2026-41989 fixable on pre-fix non-FIPS host, got %+v", resPreFix.Findings)
		}

		// 3. FIPS host with FIPS package -> evaluates ONLY against FIPS tracks (2 findings: 41989 + 41990, zero duplicate standard track!)
		fipsHost := nonFIPSHost
		fipsHost.ProESMAttached = true
		fipsHost.ProFIPSAttached = true
		fipsPkg := model.InstalledPkg{
			Name: "libgcrypt20", Arch: "amd64", Version: "1.10.3-2ubuntu0.1~Fips1~rc6",
			SourceName: "libgcrypt20", SourceVersion: "1.10.3-2ubuntu0.1~Fips1~rc6",
			CandidateVersion: "1.12.0-2ubuntu0.1~Fips1~rc11", Component: "main", IsOfficialOrigin: true,
		}
		resFIPS := Evaluate(fipsHost, []model.InstalledPkg{fipsPkg}, advs)
		if len(resFIPS.Findings) != 2 {
			t.Fatalf("expected 2 FIPS findings (41989 + 41990 without standard duplicate), got %d: %+v", len(resFIPS.Findings), resFIPS.Findings)
		}
		for _, f := range resFIPS.Findings {
			if f.State != model.StateFixable || f.Advisory.Pocket != "fips-updates" {
				t.Errorf("expected fixable fips-updates finding, got %+v", f)
			}
		}
	})

	t.Run("binary package with different epoch than source package (bsdutils from util-linux)", func(t *testing.T) {
		host := model.HostInfo{DistroID: "ubuntu", BaseDistro: "ubuntu", Codename: "noble", Arch: "arm64", Tier: model.TierNative}
		adv := model.Advisory{
			ID: "CVE-2026-53612", SourcePkg: "util-linux", Release: "noble",
			FixedVersion: "2.39.3-9ubuntu6.6", Severity: model.SeverityMedium, TriageStatus: "fixed",
		}

		// When repo only has the already-installed 1:2.39.3-9ubuntu6, must NOT falsely report fixable!
		stalePkg := model.InstalledPkg{
			Name: "bsdutils", Arch: "arm64", Version: "1:2.39.3-9ubuntu6",
			SourceName: "util-linux", SourceVersion: "2.39.3-9ubuntu6",
			CandidateVersion: "1:2.39.3-9ubuntu6", IsOfficialOrigin: true,
			AvailableVersions: []model.AvailableVersion{
				{Version: "1:2.39.3-9ubuntu6", Priority: 500, IsOfficial: true},
			},
		}
		resStale := Evaluate(host, []model.InstalledPkg{stalePkg}, []model.Advisory{adv})
		if len(resStale.Findings) != 1 || resStale.Findings[0].State != model.StateBlocked || resStale.Findings[0].BlockReason != model.BlockRepoStale {
			t.Fatalf("expected blocked/candidate-below-fix when only 1:2.39.3-9ubuntu6 exists, got %+v", resStale.Findings)
		}

		// When repo has 1:2.39.3-9ubuntu6.6, classified as fixable!
		fixablePkg := stalePkg
		fixablePkg.CandidateVersion = "1:2.39.3-9ubuntu6.6"
		fixablePkg.AvailableVersions = []model.AvailableVersion{
			{Version: "1:2.39.3-9ubuntu6.6", Priority: 500, IsOfficial: true},
			{Version: "1:2.39.3-9ubuntu6", Priority: 500, IsOfficial: true},
		}
		resFixable := Evaluate(host, []model.InstalledPkg{fixablePkg}, []model.Advisory{adv})
		if len(resFixable.Findings) != 1 || resFixable.Findings[0].State != model.StateFixable {
			t.Fatalf("expected fixable when 1:2.39.3-9ubuntu6.6 is available, got %+v", resFixable.Findings)
		}
	})
}
