package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/git-johnson/suture/internal/apt"
	"github.com/git-johnson/suture/internal/model"
)

type stubRunner struct {
	arch string
}

func (s stubRunner) Run(_ context.Context, name string, args ...string) (apt.CommandResult, error) {
	if name == "dpkg" && len(args) == 1 && args[0] == "--print-architecture" {
		return apt.CommandResult{Stdout: s.arch + "\n"}, nil
	}
	return apt.CommandResult{}, errors.New("unexpected command")
}

func (s stubRunner) RunWithOptions(ctx context.Context, _ apt.RunOptions, name string, args ...string) (apt.CommandResult, error) {
	return s.Run(ctx, name, args...)
}

func TestDetectOSReleaseFixtures(t *testing.T) {
	emptyAPT := t.TempDir()

	tests := []struct {
		name           string
		fixture        string
		wantErr        bool
		wantDistro     string
		wantBase       string
		wantCodename   string
		wantTier       model.SupportTier
		wantArch       string
	}{
		{
			name:         "Debian 12 Tier 1",
			fixture:      "os-release-debian12",
			wantDistro:   "debian",
			wantBase:     "debian",
			wantCodename: "bookworm",
			wantTier:     model.TierNative,
			wantArch:     "amd64",
		},
		{
			name:         "Ubuntu 24.04 Tier 1",
			fixture:      "os-release-ubuntu2404",
			wantDistro:   "ubuntu",
			wantBase:     "ubuntu",
			wantCodename: "noble",
			wantTier:     model.TierNative,
			wantArch:     "arm64",
		},
		{
			name:         "Proxmox VE Tier 2 Debian",
			fixture:      "os-release-proxmox",
			wantDistro:   "proxmox",
			wantBase:     "debian",
			wantCodename: "bookworm",
			wantTier:     model.TierInherited,
			wantArch:     "amd64",
		},
		{
			name:         "Linux Mint Tier 2 Ubuntu",
			fixture:      "os-release-linuxmint",
			wantDistro:   "linuxmint",
			wantBase:     "ubuntu",
			wantCodename: "noble",
			wantTier:     model.TierInherited,
			wantArch:     "amd64",
		},
		{
			name:    "Fedora unsupported",
			fixture: "os-release-fedora",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join("..", "..", "testdata", tc.fixture)
			got, err := Detect(context.Background(), stubRunner{arch: tc.wantArch}, DetectOptions{
				OSReleasePath: path,
				APTDir:        emptyAPT,
			})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (info=%+v)", got)
				}
				if !errors.Is(err, ErrUnsupportedOS) {
					t.Fatalf("expected ErrUnsupportedOS, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.DistroID != tc.wantDistro || got.BaseDistro != tc.wantBase || got.Codename != tc.wantCodename || got.Tier != tc.wantTier || got.Arch != tc.wantArch {
				t.Errorf("got %+v, want distro=%s base=%s codename=%s tier=%s arch=%s",
					got, tc.wantDistro, tc.wantBase, tc.wantCodename, tc.wantTier, tc.wantArch)
			}
		})
	}
}

func TestDetectProESMAttached(t *testing.T) {
	t.Run("legacy list enabled", func(t *testing.T) {
		aptDir := t.TempDir()
		sourcesD := filepath.Join(aptDir, "sources.list.d")
		if err := os.MkdirAll(sourcesD, 0o755); err != nil {
			t.Fatal(err)
		}
		content := "deb https://esm.ubuntu.com/apps/ubuntu noble-apps-security main\n"
		if err := os.WriteFile(filepath.Join(sourcesD, "ubuntu-esm-apps.list"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}

		attached, err := DetectProESMAttached(aptDir)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !attached {
			t.Errorf("expected ProESMAttached=true for active legacy esm.ubuntu.com source")
		}
	})

	t.Run("deb822 enabled vs disabled", func(t *testing.T) {
		aptDir := t.TempDir()
		sourcesD := filepath.Join(aptDir, "sources.list.d")
		if err := os.MkdirAll(sourcesD, 0o755); err != nil {
			t.Fatal(err)
		}
		disabledContent := `Types: deb
URIs: https://esm.ubuntu.com/infra/ubuntu
Suites: noble-infra-security
Components: main
Enabled: no
`
		if err := os.WriteFile(filepath.Join(sourcesD, "ubuntu-esm-infra.sources"), []byte(disabledContent), 0o644); err != nil {
			t.Fatal(err)
		}
		attached, err := DetectProESMAttached(aptDir)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if attached {
			t.Errorf("expected ProESMAttached=false when DEB822 stanza has Enabled: no")
		}

		enabledContent := `Types: deb
URIs: https://esm.ubuntu.com/infra/ubuntu
Suites: noble-infra-security
Components: main
`
		if err := os.WriteFile(filepath.Join(sourcesD, "ubuntu-esm-infra.sources"), []byte(enabledContent), 0o644); err != nil {
			t.Fatal(err)
		}
		attached, err = DetectProESMAttached(aptDir)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !attached {
			t.Errorf("expected ProESMAttached=true when DEB822 stanza is enabled")
		}
	})
}
