package feed

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/git-johnson/suture/internal/model"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestParseDebianTrackerJSON(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "debian-tracker.json"))
	if err != nil {
		t.Fatal(err)
	}

	advisories, err := ParseDebianTrackerJSON(data, "bookworm", false)
	if err != nil {
		t.Fatalf("ParseDebianTrackerJSON failed: %v", err)
	}

	// CVE-2024-0001 (fixed_version == "0") and CVE-2024-0002 (undetermined) should be skipped.
	if len(advisories) != 4 {
		t.Fatalf("got %d advisories, want 4: %+v", len(advisories), advisories)
	}

	byID := make(map[string]model.Advisory)
	for _, a := range advisories {
		byID[a.ID] = a
	}

	a1 := byID["CVE-2024-5535"]
	if a1.Severity != model.SeverityHigh || a1.FixedVersion != "3.0.13-1~deb12u1" || a1.TriageStatus != "fixed" || a1.Pocket != "security" {
		t.Errorf("unexpected CVE-2024-5535: %+v", a1)
	}
	if len(a1.References) != 2 {
		t.Errorf("expected tracker + bug reference, got %v", a1.References)
	}

	// urgency "medium**" -> SeverityMedium
	a2 := byID["CVE-2024-9999"]
	if a2.Severity != model.SeverityMedium {
		t.Errorf("expected medium for urgency 'medium**', got %q", a2.Severity)
	}

	// nodsa_reason "postponed"
	a3 := byID["CVE-2023-45853"]
	if a3.TriageStatus != "postponed" || a3.FixedVersion != "" {
		t.Errorf("unexpected postponed advisory: %+v", a3)
	}

	// includeNonActionable = true should include CVE-2024-0001 and CVE-2024-0002
	allAdvisories, err := ParseDebianTrackerJSON(data, "bookworm", true)
	if err != nil {
		t.Fatalf("ParseDebianTrackerJSON(all) failed: %v", err)
	}
	if len(allAdvisories) != 6 {
		t.Fatalf("got %d total advisories, want 6", len(allAdvisories))
	}
}

func TestDebianProviderSyncConditionalGETAndStaleness(t *testing.T) {
	payload, err := os.ReadFile(filepath.Join("..", "..", "testdata", "debian-tracker.json"))
	if err != nil {
		t.Fatal(err)
	}

	const testETag = `"debian-etag-v1"`
	hits := 0
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hits++
			hdr := make(http.Header)
			hdr.Set("ETag", testETag)
			if r.Header.Get("If-None-Match") == testETag {
				return &http.Response{
					StatusCode: http.StatusNotModified,
					Header:     hdr,
					Body:       io.NopCloser(bytes.NewReader(nil)),
				}, nil
			}
			hdr.Set("Content-Type", "application/json")
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     hdr,
				Body:       io.NopCloser(bytes.NewReader(payload)),
			}, nil
		}),
	}

	cacheDir := t.TempDir()
	cache := NewCache(cacheDir, 24*time.Hour)
	provider := &DebianProvider{
		SourceURL: "https://mock.local/debian-tracker.json",
		Cache:     cache,
		Client:    client,
	}

	hostInfo := model.HostInfo{BaseDistro: "debian", Codename: "bookworm"}

	// First sync downloads payload
	meta1, err := provider.Sync(context.Background(), hostInfo, SyncOptions{})
	if err != nil {
		t.Fatalf("first sync failed: %v", err)
	}
	if meta1.NotModified || meta1.ETag != testETag || meta1.RecordCount != 4 {
		t.Errorf("unexpected meta1: %+v", meta1)
	}

	// Second sync gets 304 Not Modified
	meta2, err := provider.Sync(context.Background(), hostInfo, SyncOptions{})
	if err != nil {
		t.Fatalf("second sync failed: %v", err)
	}
	if !meta2.NotModified || meta2.RecordCount != 4 {
		t.Errorf("expected NotModified=true on second sync, got %+v", meta2)
	}

	// Third sync with Force=true bypasses ETag
	meta3, err := provider.Sync(context.Background(), hostInfo, SyncOptions{Force: true})
	if err != nil {
		t.Fatalf("forced sync failed: %v", err)
	}
	if meta3.NotModified {
		t.Errorf("expected NotModified=false on forced sync")
	}
	if hits != 3 {
		t.Errorf("server hits=%d, want 3", hits)
	}

	// Load from cache
	advs, loadedMeta, err := provider.Load(context.Background(), hostInfo)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(advs) != 4 || loadedMeta.Release != "bookworm" {
		t.Errorf("unexpected loaded data: count=%d meta=%+v", len(advs), loadedMeta)
	}

	// Staleness warning goes only to provided stderr buffer
	var stderr bytes.Buffer
	staleMeta := loadedMeta
	staleMeta.UpdatedAt = time.Now().Add(-48 * time.Hour)
	if !cache.WarnIfStale(&stderr, staleMeta, time.Now()) {
		t.Errorf("expected stale=true for 48h old cache")
	}
	if !strings.Contains(stderr.String(), "warning: cached advisory feed") {
		t.Errorf("expected staleness warning message, got %q", stderr.String())
	}
}

func TestParseDebianAdvisoryListAndSyncAttach(t *testing.T) {
	dsaList := `[15 Jul 2024] DSA-5731-1 openssl - security update
	{CVE-2024-5535 CVE-2024-4741}
	[bookworm] - openssl 3.0.13-1~deb12u1
	[bullseye] - openssl 1.1.1w-0+deb11u2

[20 Jul 2024] DSA-5735-1 curl - security update
	{CVE-2024-2398}
	[bookworm] - curl 7.88.1-10+deb12u6
`
	dlaList := `[10 Aug 2024] DLA-3850-1 openssl - LTS security update
	{CVE-2024-5535}
	[bullseye] - openssl 1.1.1w-0+deb11u2
`

	// Bookworm should pick up DSA-5731-1 and DSA-5735-1, NOT bullseye-only DLA-3850-1.
	gotDSA := ParseDebianAdvisoryList([]byte(dsaList), "bookworm")
	if ids := gotDSA["openssl|CVE-2024-5535"]; len(ids) != 1 || ids[0] != "DSA-5731-1" {
		t.Errorf("expected DSA-5731-1 for bookworm openssl CVE-2024-5535, got %v", ids)
	}
	if ids := gotDSA["curl|CVE-2024-2398"]; len(ids) != 1 || ids[0] != "DSA-5735-1" {
		t.Errorf("expected DSA-5735-1 for bookworm curl CVE-2024-2398, got %v", ids)
	}
	gotDLA := ParseDebianAdvisoryList([]byte(dlaList), "bookworm")
	if len(gotDLA) != 0 {
		t.Errorf("expected zero bullseye DLA matches for bookworm, got %v", gotDLA)
	}

	// End-to-end Sync + Load attaches DSA aliases onto parsed advisories.
	payload, err := os.ReadFile(filepath.Join("..", "..", "testdata", "debian-tracker.json"))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var body []byte
			switch r.URL.Path {
			case "/tracker.json":
				body = payload
			case "/dsa-list":
				body = []byte(dsaList)
			case "/dla-list":
				body = []byte(dlaList)
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(bytes.NewReader(nil))}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"ETag": []string{`"v1"`}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}, nil
		}),
	}

	provider := &DebianProvider{
		SourceURL:  "https://mock.local/tracker.json",
		DSAListURL: "https://mock.local/dsa-list",
		DLAListURL: "https://mock.local/dla-list",
		Cache:      NewCache(t.TempDir(), 24*time.Hour),
		Client:     client,
	}
	hostInfo := model.HostInfo{BaseDistro: "debian", Codename: "bookworm"}

	if _, err := provider.Sync(context.Background(), hostInfo, SyncOptions{}); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}
	advs, _, err := provider.Load(context.Background(), hostInfo)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	matchedDSA := false
	for _, a := range advs {
		if a.ID == "CVE-2024-5535" && a.MatchesID("DSA-5731-1") {
			matchedDSA = true
		}
	}
	if !matchedDSA {
		t.Errorf("expected CVE-2024-5535 to match alias DSA-5731-1 after sync/load, got %+v", advs)
	}
}
