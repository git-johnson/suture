package render

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/git-johnson/suture/internal/model"
)

func TestWriteStatusJSONGolden(t *testing.T) {
	fixedTime := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	report := model.StatusReport{
		Host: model.HostInfo{
			DistroID:       "debian",
			BaseDistro:     "debian",
			Codename:       "bookworm",
			Arch:           "amd64",
			Tier:           model.TierNative,
			ProESMAttached: false,
		},
		Feed: model.FeedMetadata{
			BaseDistro:  "debian",
			Release:     "bookworm",
			SourceURL:   "https://security-tracker.debian.org/tracker/data/json",
			UpdatedAt:   fixedTime,
			RecordCount: 42,
		},
		FeedStale: false,
		Counts: model.StatusCounts{
			Fixable: 2,
			Blocked: 1,
			BlockedByReason: map[string]int{
				"apt-hold": 1,
			},
			Unfixed:        3,
			Untracked:      1,
			TotalInstalled: 120,
		},
		RebootRequired: false,
	}

	var buf bytes.Buffer
	if err := WriteStatusJSON(&buf, report); err != nil {
		t.Fatalf("WriteStatusJSON failed: %v", err)
	}

	// Ensure valid JSON with zero stray output
	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v\noutput:\n%s", err, buf.String())
	}

	goldenPath := filepath.Join("..", "..", "testdata", "status-golden.json")
	wantBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden file: %v", err)
	}
	if buf.String() != string(wantBytes) {
		t.Errorf("JSON output mismatch:\ngot:\n%s\nwant:\n%s", buf.String(), string(wantBytes))
	}
}

func TestWriteListJSONEmptyFindingsNotNull(t *testing.T) {
	var buf bytes.Buffer
	report := model.ListReport{
		Host:          model.HostInfo{DistroID: "debian", BaseDistro: "debian", Codename: "bookworm", Arch: "amd64", Tier: model.TierNative},
		FeedUpdatedAt: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC),
		Findings:      nil,
	}
	if err := WriteListJSON(&buf, report); err != nil {
		t.Fatalf("WriteListJSON failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"findings": []`) {
		t.Errorf("expected empty array for findings, got:\n%s", buf.String())
	}
}

func TestTableRendererNoColorNoANSI(t *testing.T) {
	var buf bytes.Buffer
	tr := NewTableRenderer(&buf, true)
	tr.RenderList(model.ListReport{
		Host: model.HostInfo{DistroID: "debian", BaseDistro: "debian", Codename: "bookworm", Arch: "amd64", Tier: model.TierNative},
		Findings: []model.Finding{
			{
				Advisory: model.Advisory{
					ID:           "CVE-2024-5535",
					SourcePkg:    "openssl",
					FixedVersion: "3.0.13-1~deb12u1",
					Severity:     model.SeverityHigh,
				},
				State: model.StateFixable,
				AffectedPkgs: []model.InstalledPkg{
					{Name: "openssl", Version: "3.0.11-1~deb12u2"},
				},
			},
		},
	})
	out := buf.String()
	if strings.Contains(out, "\x1b[") {
		t.Errorf("expected zero ANSI escape codes when noColor=true, got %q", out)
	}
	if !strings.Contains(out, "CVE-2024-5535") || !strings.Contains(out, "HIGH") || !strings.Contains(out, "fixable") {
		t.Errorf("expected finding details in table output, got:\n%s", out)
	}
}
