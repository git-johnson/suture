package feed

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/git-johnson/suture/internal/model"
	"github.com/ulikunitz/xz"
)

func TestParseUbuntuOSVJSONAndArchives(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "ubuntu-osv.json"))
	if err != nil {
		t.Fatal(err)
	}

	var recs []osvRecord
	if err := json.Unmarshal(raw, &recs); err != nil {
		t.Fatal(err)
	}

	// Build ZIP archive in memory
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	for _, r := range recs {
		fw, err := zw.Create(r.ID + ".json")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(r)
		_, _ = fw.Write(b)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	// Build tar.xz archive in memory
	var xzBuf bytes.Buffer
	xw, err := xz.NewWriter(&xzBuf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(xw)
	for _, r := range recs {
		b, _ := json.Marshal(r)
		hdr := &tar.Header{
			Name: "osv/" + r.ID + ".json",
			Mode: 0o644,
			Size: int64(len(b)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := xw.Close(); err != nil {
		t.Fatal(err)
	}

	payloads := map[string][]byte{
		"json":   raw,
		"zip":    zipBuf.Bytes(),
		"tar.xz": xzBuf.Bytes(),
	}

	for name, data := range payloads {
		t.Run(name, func(t *testing.T) {
			advs, err := ParseUbuntuOSVPayload(data, "noble")
			if err != nil {
				t.Fatalf("ParseUbuntuOSVPayload(%s) failed: %v", name, err)
			}

			// Should contain 3 advisories for noble (CVE-2024-5535 merged with USN-6848-1, CVE-2024-7777 ESM, CVE-2024-8888 curl).
			// CVE-2024-1111 is jammy-only and must be excluded.
			if len(advs) != 3 {
				t.Fatalf("got %d advisories, want 3: %+v", len(advs), advs)
			}

			byID := make(map[string]model.Advisory)
			for _, a := range advs {
				byID[a.ID] = a
			}

			ossl := byID["CVE-2024-5535"]
			if ossl.SourcePkg != "openssl" || ossl.FixedVersion != "3.0.13-0ubuntu3.2" || ossl.Severity != model.SeverityHigh || ossl.RequiresPro {
				t.Errorf("unexpected openssl advisory: %+v", ossl)
			}
			if !ossl.MatchesID("USN-6848-1") || !ossl.MatchesID("UBUNTU-CVE-2024-5535") {
				t.Errorf("expected USN-6848-1 and UBUNTU-CVE-2024-5535 aliases on CVE-2024-5535, got %v", ossl.Aliases)
			}

			redis := byID["CVE-2024-7777"]
			if !redis.RequiresPro || redis.Severity != model.SeverityCritical || redis.Pocket != "esm-apps" {
				t.Errorf("unexpected ESM advisory: %+v", redis)
			}

			curl := byID["CVE-2024-8888"]
			if curl.RequiresPro || curl.Severity != model.SeverityMedium || curl.Pocket != "updates" {
				t.Errorf("unexpected curl advisory: %+v", curl)
			}
		})
	}
}

func TestUbuntuProviderSyncAndLoad(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "ubuntu-osv.json"))
	if err != nil {
		t.Fatal(err)
	}

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			hdr.Set("ETag", `"ubuntu-v1"`)
			if r.Header.Get("If-None-Match") == `"ubuntu-v1"` {
				return &http.Response{
					StatusCode: http.StatusNotModified,
					Header:     hdr,
					Body:       io.NopCloser(bytes.NewReader(nil)),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     hdr,
				Body:       io.NopCloser(bytes.NewReader(raw)),
			}, nil
		}),
	}

	cache := NewCache(t.TempDir(), 24*time.Hour)
	provider := &UbuntuProvider{
		SourceURL: "https://mock.local/ubuntu-osv.json",
		Cache:     cache,
		Client:    client,
	}
	hostInfo := model.HostInfo{BaseDistro: "ubuntu", Codename: "noble"}

	meta, err := provider.Sync(context.Background(), hostInfo, SyncOptions{})
	if err != nil {
		t.Fatalf("Sync failed: %v", err)
	}
	if meta.RecordCount != 3 || meta.NotModified {
		t.Errorf("unexpected sync meta: %+v", meta)
	}

	meta2, err := provider.Sync(context.Background(), hostInfo, SyncOptions{})
	if err != nil {
		t.Fatalf("Second sync failed: %v", err)
	}
	if !meta2.NotModified || meta2.RecordCount != 3 {
		t.Errorf("expected 304 NotModified on second sync, got %+v", meta2)
	}

	advs, _, err := provider.Load(context.Background(), hostInfo)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(advs) != 3 {
		t.Fatalf("got %d loaded advisories, want 3", len(advs))
	}
}

func TestParseUbuntuOSV192RealFixtureAndNoSiblingLeakage(t *testing.T) {
	// 1. Real Canonical OSV 1.9.2 fixture (sqlite3 CVE-2026-39113 + USN-8775-1).
	fixturePath := filepath.Join("..", "..", "testdata", "ubuntu-osv-192-sqlite.tar.gz")
	advs, err := ParseUbuntuOSVFile(fixturePath, "noble")
	if err != nil {
		t.Fatalf("ParseUbuntuOSVFile failed: %v", err)
	}
	if len(advs) != 1 {
		t.Fatalf("got %d advisories, want 1: %+v", len(advs), advs)
	}
	sq := advs[0]
	if sq.ID != "CVE-2026-39113" || sq.SourcePkg != "sqlite3" || sq.FixedVersion != "3.45.1-1ubuntu2.8" {
		t.Errorf("unexpected sqlite advisory: %+v", sq)
	}
	if sq.Severity != model.SeverityMedium {
		t.Errorf("expected OSV 1.9.2 Ubuntu severity=medium, got %q", sq.Severity)
	}
	if !sq.MatchesID("USN-8775-1") {
		t.Errorf("expected USN-8775-1 alias on CVE-2026-39113, got %v", sq.Aliases)
	}

	// 2. Multi-CVE USN must NOT copy sibling CVEs onto each other (prevents sibling leakage and O(K^2) cache blowup).
	multiPayload := `[
		{
			"schema_version": "1.9.2",
			"id": "UBUNTU-CVE-2024-35195",
			"upstream": ["CVE-2024-35195"],
			"related": ["USN-8344-1"],
			"severity": [{"type": "Ubuntu", "score": "medium"}],
			"affected": [{
				"package": {"ecosystem": "Ubuntu:Pro:24.04:LTS", "name": "python-pip"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "24.0+dfsg-1ubuntu1.3+esm1"}]}],
				"ecosystem_specific": {"availability": "Available with Ubuntu Pro: https://ubuntu.com/pro"}
			}]
		},
		{
			"schema_version": "1.9.2",
			"id": "UBUNTU-CVE-2025-66471",
			"upstream": ["CVE-2025-66471"],
			"related": ["USN-8344-1"],
			"severity": [{"type": "Ubuntu", "score": "high"}],
			"affected": [{
				"package": {"ecosystem": "Ubuntu:Pro:24.04:LTS", "name": "python-pip"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "24.0+dfsg-1ubuntu1.3+esm3"}]}],
				"ecosystem_specific": {"availability": "Available with Ubuntu Pro: https://ubuntu.com/pro"}
			}]
		},
		{
			"schema_version": "1.9.2",
			"id": "USN-8344-1",
			"upstream": ["UBUNTU-CVE-2024-35195", "UBUNTU-CVE-2025-66471"],
			"affected": [{
				"package": {"ecosystem": "Ubuntu:Pro:24.04:LTS", "name": "python-pip"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "24.0+dfsg-1ubuntu1.3+esm3"}]}],
				"database_specific": {
					"cves_map": {
						"ecosystem": "Ubuntu:Pro:24.04:LTS",
						"cves": [
							{"id": "CVE-2024-35195", "severity": [{"type": "Ubuntu", "score": "medium"}]},
							{"id": "CVE-2025-66471", "severity": [{"type": "Ubuntu", "score": "high"}]}
						]
					}
				}
			}],
			"references": [
				{"type": "ADVISORY", "url": "https://ubuntu.com/security/notices/USN-8344-1"},
				{"type": "REPORT", "url": "https://ubuntu.com/security/CVE-2024-35195"},
				{"type": "REPORT", "url": "https://ubuntu.com/security/CVE-2025-66471"}
			]
		}
	]`

	multiAdvs, err := ParseUbuntuOSVPayload([]byte(multiPayload), "noble")
	if err != nil {
		t.Fatalf("ParseUbuntuOSVPayload(multi) failed: %v", err)
	}
	if len(multiAdvs) != 2 {
		t.Fatalf("got %d advisories, want 2: %+v", len(multiAdvs), multiAdvs)
	}

	byID := make(map[string]model.Advisory)
	for _, a := range multiAdvs {
		byID[a.ID] = a
	}

	c1 := byID["CVE-2024-35195"]
	c2 := byID["CVE-2025-66471"]

	if c1.MatchesID("CVE-2025-66471") || c2.MatchesID("CVE-2024-35195") {
		t.Errorf("sibling CVEs leaked into aliases: c1=%v c2=%v", c1.Aliases, c2.Aliases)
	}
	if !c1.MatchesID("USN-8344-1") || !c2.MatchesID("USN-8344-1") {
		t.Errorf("expected both CVEs to match USN-8344-1: c1=%v c2=%v", c1.Aliases, c2.Aliases)
	}
	if c1.Severity != model.SeverityMedium || c2.Severity != model.SeverityHigh {
		t.Errorf("unexpected severities: c1=%s c2=%s", c1.Severity, c2.Severity)
	}
	if c1.Pocket != "esm" || c2.Pocket != "esm" {
		t.Errorf("expected generic esm pocket for unlabelled Ubuntu Pro availability so component refines it, got c1=%q c2=%q", c1.Pocket, c2.Pocket)
	}
}

func TestUbuntuEdgeFixtureFIPSWithdrawnDateAnomalyAndSourceFilteredCache(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "testdata", "ubuntu-osv-edge.tar.gz")
	advs, err := ParseUbuntuOSVFile(fixturePath, "noble")
	if err != nil {
		t.Fatalf("ParseUbuntuOSVFile(edge) failed: %v", err)
	}

	var (
		has41989Std  bool
		has41989FIPS bool
		has41990FIPS bool
		has41990Std  bool
		got6716      *model.Advisory
	)

	for i := range advs {
		a := &advs[i]
		switch a.ID {
		case "CVE-2026-41989":
			if !a.RequiresPro && a.FixedVersion == "1.10.3-2ubuntu0.1" && a.MatchesID("USN-8319-1") {
				has41989Std = true
			}
			if a.RequiresPro && a.Pocket == "fips-updates" && a.FixedVersion == "1.12.0-2ubuntu0.1~Fips1~rc11" {
				has41989FIPS = true
			}
		case "CVE-2026-41990":
			if a.RequiresPro && a.Pocket == "fips-updates" && a.FixedVersion == "1.12.0-2ubuntu0.1~Fips1~rc11" {
				has41990FIPS = true
			}
			if !a.RequiresPro {
				has41990Std = true
			}
		case "CVE-2024-6716":
			got6716 = a
		}
	}

	if !has41989Std || !has41989FIPS {
		t.Errorf("expected both standard and fips-updates tracks for CVE-2026-41989; got std=%v fips=%v (all=%+v)", has41989Std, has41989FIPS, advs)
	}
	if !has41990FIPS || has41990Std {
		t.Errorf("expected FIPS-updates-only track for CVE-2026-41990; got fips=%v std=%v", has41990FIPS, has41990Std)
	}
	if got6716 == nil || got6716.TriageStatus != "not-affected" || got6716.FixedVersion != "" {
		t.Errorf("expected withdrawn CVE-2024-6716 to be not-affected with empty fixed_version, got %+v", got6716)
	}

	// Verify non-withdrawn ISO date anomaly in fixed version is rejected as undetermined.
	dateAnomalyJSON := `[{
		"schema_version": "1.9.2",
		"id": "UBUNTU-CVE-2024-99999",
		"severity": [{"type": "Ubuntu", "score": "low"}],
		"affected": [{
			"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "tiff"},
			"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2024-08-16"}]}]
		}]
	}]`
	dateAdvs, err := ParseUbuntuOSVPayload([]byte(dateAnomalyJSON), "noble")
	if err != nil {
		t.Fatalf("ParseUbuntuOSVPayload(dateAnomaly) failed: %v", err)
	}
	if len(dateAdvs) != 1 || dateAdvs[0].TriageStatus != "undetermined" || dateAdvs[0].FixedVersion != "" {
		t.Errorf("expected date-like fixed version to be rejected as undetermined, got %+v", dateAdvs)
	}

	// Verify Sync writes deduplicated gzipped cache and LoadForSources filters accurately.
	rawTar, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"ETag": []string{`"edge-1"`}},
				Body:       io.NopCloser(bytes.NewReader(rawTar)),
			}, nil
		}),
	}
	cacheDir := t.TempDir()
	provider := &UbuntuProvider{
		SourceURL: "https://mock.local/edge-fixture.tar.gz",
		Cache:     NewCache(cacheDir, 24*time.Hour),
		Client:    client,
	}
	hostInfo := model.HostInfo{BaseDistro: "ubuntu", Codename: "noble"}
	if _, err := provider.Sync(context.Background(), hostInfo, SyncOptions{}); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	if _, err := os.Stat(filepath.Join(cacheDir, "ubuntu-noble.cache.gz")); err != nil {
		t.Errorf("expected compressed ubuntu-noble.cache.gz cache file: %v", err)
	}

	// LoadForSources with tiff only -> 0 actionable advisories (CVE-2024-6716 is withdrawn/not-affected).
	tiffOnly, _, err := provider.LoadForSources(context.Background(), hostInfo, map[string]bool{"tiff": true})
	if err != nil {
		t.Fatalf("LoadForSources(tiff) failed: %v", err)
	}
	if len(tiffOnly) != 0 {
		t.Errorf("expected 0 actionable advisories for tiff, got %+v", tiffOnly)
	}

	// LoadForSources with libgcrypt20 only -> returns actionable libgcrypt20 advisories only.
	gcryptOnly, _, err := provider.LoadForSources(context.Background(), hostInfo, map[string]bool{"libgcrypt20": true})
	if err != nil {
		t.Fatalf("LoadForSources(libgcrypt20) failed: %v", err)
	}
	if len(gcryptOnly) != 3 {
		t.Errorf("expected 3 actionable libgcrypt20 track entries (41989 std, 41989 fips, 41990 fips), got %d: %+v", len(gcryptOnly), gcryptOnly)
	}
}
