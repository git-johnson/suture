package feed

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/git-johnson/suture/internal/model"
)

const (
	DefaultDebianTrackerURL = "https://security-tracker.debian.org/tracker/data/json"
	DefaultDebianDSAListURL = "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DSA/list"
	DefaultDebianDLAListURL = "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DLA/list"

	debianCacheFile   = "debian-tracker.json"
	debianDSAListFile = "debian-dsa-list.txt"
	debianDLAListFile = "debian-dla-list.txt"
)

var (
	// Matches: [15 Jul 2024] DSA-5731-1 openssl - security update
	// or:      [10 Aug 2024] DLA-3850-1 curl - LTS security update
	debianAdvHeaderRe = regexp.MustCompile(`^\[[^\]]+\]\s+((?:DSA|DLA)-\d+-\d+)\s+(\S+)`)
	// Matches: [bookworm] - openssl 3.0.13-1~deb12u1
	debianAdvReleaseRe = regexp.MustCompile(`^\[([^\]]+)\]\s+-\s+(\S+)`)
)

// DebianProvider fetches and parses the Debian Security Tracker JSON feed and optional
// official DSA/DLA lists for native DSA/DLA advisory ID resolution.
type DebianProvider struct {
	SourceURL  string
	DSAListURL string
	DLAListURL string
	Cache      *Cache
	Client     *http.Client
}

type debianIssue struct {
	Description string                   `json:"description"`
	DebianBug   int                      `json:"debianbug"`
	Scope       string                   `json:"scope"`
	Releases    map[string]debianRelease `json:"releases"`
}

type debianRelease struct {
	Status       string            `json:"status"`
	Repositories map[string]string `json:"repositories"`
	FixedVersion string            `json:"fixed_version"`
	Urgency      string            `json:"urgency"`
	NoDSA        string            `json:"nodsa"`
	NoDSAReason  string            `json:"nodsa_reason"`
}

func (p *DebianProvider) sourceURL() string {
	if p.SourceURL != "" {
		return p.SourceURL
	}
	return DefaultDebianTrackerURL
}

// Sync fetches the Debian Security Tracker JSON using conditional GET and updates the local cache,
// along with best-effort syncing of official DSA/DLA lists when configured.
func (p *DebianProvider) Sync(ctx context.Context, host model.HostInfo, opts SyncOptions) (model.FeedMetadata, error) {
	writeDir, err := p.Cache.ResolveWriteDir()
	if err != nil {
		return model.FeedMetadata{}, err
	}

	var prevMeta model.FeedMetadata
	if existing, _, err := p.Cache.ReadMetadata(); err == nil && existing.BaseDistro == "debian" && existing.SourceURL == p.sourceURL() {
		prevMeta = existing
	}

	res, err := FetchConditional(ctx, p.Client, p.sourceURL(), prevMeta.ETag, prevMeta.LastModified, opts.Force)
	if err != nil {
		return model.FeedMetadata{}, fmt.Errorf("sync debian feed: %w", err)
	}

	// Best-effort refresh of official DSA/DLA lists when URLs are configured.
	p.syncAdvisoryListBestEffort(ctx, writeDir, p.DSAListURL, debianDSAListFile, opts.Force)
	p.syncAdvisoryListBestEffort(ctx, writeDir, p.DLAListURL, debianDLAListFile, opts.Force)

	now := time.Now().UTC()
	if res.NotModified {
		// Verify cached payload still exists; if not, re-fetch unconditionally.
		if payload, readErr := p.Cache.ReadPayload(debianCacheFile); readErr == nil {
			advisories, parseErr := ParseDebianTrackerJSON(payload, host.Codename, false)
			if parseErr == nil {
				meta := model.FeedMetadata{
					BaseDistro:   "debian",
					Release:      host.Codename,
					SourceURL:    p.sourceURL(),
					UpdatedAt:    now,
					ETag:         res.ETag,
					LastModified: res.LastModified,
					NotModified:  true,
					RecordCount:  len(advisories),
				}
				if err := p.Cache.WriteMetadata(writeDir, meta); err != nil {
					return model.FeedMetadata{}, err
				}
				return meta, nil
			}
		}
		// Fallback to forced fetch if cache payload was missing or corrupt.
		res, err = FetchConditional(ctx, p.Client, p.sourceURL(), "", "", true)
		if err != nil {
			return model.FeedMetadata{}, fmt.Errorf("sync debian feed (forced fallback): %w", err)
		}
	}

	// Validate JSON before writing to cache.
	advisories, err := ParseDebianTrackerJSON(res.Body, host.Codename, false)
	if err != nil {
		return model.FeedMetadata{}, fmt.Errorf("parse debian tracker feed: %w", err)
	}

	if err := p.Cache.WritePayload(writeDir, debianCacheFile, res.Body); err != nil {
		return model.FeedMetadata{}, fmt.Errorf("write debian feed cache: %w", err)
	}

	meta := model.FeedMetadata{
		BaseDistro:   "debian",
		Release:      host.Codename,
		SourceURL:    p.sourceURL(),
		UpdatedAt:    now,
		ETag:         res.ETag,
		LastModified: res.LastModified,
		NotModified:  false,
		RecordCount:  len(advisories),
	}
	if err := p.Cache.WriteMetadata(writeDir, meta); err != nil {
		return model.FeedMetadata{}, fmt.Errorf("write debian metadata: %w", err)
	}

	return meta, nil
}

func (p *DebianProvider) syncAdvisoryListBestEffort(ctx context.Context, writeDir, url, filename string, force bool) {
	if strings.TrimSpace(url) == "" {
		return
	}
	res, err := FetchConditional(ctx, p.Client, url, "", "", force)
	if err != nil || len(res.Body) == 0 {
		return
	}
	_ = p.Cache.WritePayload(writeDir, filename, res.Body)
}

// Load reads the cached Debian Security Tracker feed and returns active advisories for host.Codename.
func (p *DebianProvider) Load(ctx context.Context, host model.HostInfo) ([]model.Advisory, model.FeedMetadata, error) {
	return p.load(host, false)
}

// LoadAll reads the cached Debian Security Tracker feed including not-affected and undetermined entries.
func (p *DebianProvider) LoadAll(ctx context.Context, host model.HostInfo) ([]model.Advisory, model.FeedMetadata, error) {
	return p.load(host, true)
}

func (p *DebianProvider) load(host model.HostInfo, includeNonActionable bool) ([]model.Advisory, model.FeedMetadata, error) {
	meta, _, err := p.Cache.ReadMetadata()
	if err != nil {
		return nil, model.FeedMetadata{}, err
	}
	data, err := p.Cache.ReadPayload(debianCacheFile)
	if err != nil {
		return nil, model.FeedMetadata{}, err
	}
	advisories, err := ParseDebianTrackerJSON(data, host.Codename, includeNonActionable)
	if err != nil {
		return nil, model.FeedMetadata{}, fmt.Errorf("parse cached debian feed: %w", err)
	}

	// Enrich CVEs with cached DSA/DLA advisory IDs if available.
	advMap := make(map[string][]string)
	for _, listFile := range []string{debianDSAListFile, debianDLAListFile} {
		if rawList, readErr := p.Cache.ReadPayload(listFile); readErr == nil && len(rawList) > 0 {
			parsed := ParseDebianAdvisoryList(rawList, host.Codename)
			for k, ids := range parsed {
				advMap[k] = appendUniqueStrings(advMap[k], ids...)
			}
		}
	}
	if len(advMap) > 0 {
		AttachDebianAdvisories(advisories, advMap)
	}

	return advisories, meta, nil
}

// ParseDebianAdvisoryList parses Debian's official data/DSA/list or data/DLA/list format
// and returns a map keyed by "<source_pkg>|<CVE-ID>" -> sorted DSA/DLA IDs affecting codename.
func ParseDebianAdvisoryList(data []byte, codename string) map[string][]string {
	codename = strings.ToLower(strings.TrimSpace(codename))
	result := make(map[string][]string)

	var (
		curID      string
		curCVEs    []string
		curSrcPkgs map[string]bool
	)

	flush := func() {
		if curID == "" || len(curCVEs) == 0 || len(curSrcPkgs) == 0 {
			return
		}
		for srcPkg := range curSrcPkgs {
			for _, cve := range curCVEs {
				key := srcPkg + "|" + strings.ToUpper(cve)
				result[key] = appendUniqueStrings(result[key], curID)
			}
		}
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		raw := scanner.Text()
		if strings.TrimSpace(raw) == "" {
			continue
		}

		// Non-indented line starts a new DSA/DLA stanza.
		if raw[0] != ' ' && raw[0] != '\t' {
			flush()
			curID = ""
			curCVEs = nil
			curSrcPkgs = nil
			if m := debianAdvHeaderRe.FindStringSubmatch(raw); len(m) >= 3 {
				curID = m[1]
				curSrcPkgs = make(map[string]bool)
			}
			continue
		}

		if curID == "" {
			continue
		}

		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, "}") {
			inner := strings.TrimSuffix(strings.TrimPrefix(trimmed, "{"), "}")
			for _, tok := range strings.Fields(inner) {
				if strings.HasPrefix(strings.ToUpper(tok), "CVE-") {
					curCVEs = append(curCVEs, tok)
				}
			}
			continue
		}

		if m := debianAdvReleaseRe.FindStringSubmatch(trimmed); len(m) == 3 {
			rel := strings.ToLower(strings.TrimSpace(m[1]))
			srcPkg := strings.TrimSpace(m[2])
			if rel == codename && srcPkg != "" {
				curSrcPkgs[srcPkg] = true
			}
		}
	}
	flush()

	for k := range result {
		sort.Strings(result[k])
	}
	return result
}

// AttachDebianAdvisories merges parsed DSA/DLA IDs onto matching CVE advisories' Aliases and References.
func AttachDebianAdvisories(advisories []model.Advisory, advMap map[string][]string) {
	for i := range advisories {
		key := advisories[i].SourcePkg + "|" + strings.ToUpper(advisories[i].ID)
		ids, ok := advMap[key]
		if !ok || len(ids) == 0 {
			continue
		}
		advisories[i].Aliases = appendUniqueStrings(advisories[i].Aliases, ids...)
		sort.Strings(advisories[i].Aliases)
		for _, id := range ids {
			ref := "https://security-tracker.debian.org/tracker/" + id
			advisories[i].References = appendUniqueStrings(advisories[i].References, ref)
		}
	}
}

func appendUniqueStrings(dst []string, items ...string) []string {
	for _, item := range items {
		exists := false
		for _, cur := range dst {
			if cur == item {
				exists = true
				break
			}
		}
		if !exists {
			dst = append(dst, item)
		}
	}
	return dst
}

// ParseDebianTrackerJSON parses Debian Security Tracker JSON for a specific release codename.
// When includeNonActionable is false, entries with status "not-affected", "undetermined",
// or fixed_version == "0" are skipped.
func ParseDebianTrackerJSON(data []byte, codename string, includeNonActionable bool) ([]model.Advisory, error) {
	var raw map[string]map[string]debianIssue
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("decode debian tracker json: %w", err)
	}

	codename = strings.ToLower(strings.TrimSpace(codename))
	var advisories []model.Advisory

	for srcPkg, issues := range raw {
		for issueID, issue := range issues {
			rel, ok := issue.Releases[codename]
			if !ok {
				continue
			}

			status := strings.ToLower(strings.TrimSpace(rel.Status))
			fixedVer := strings.TrimSpace(rel.FixedVersion)

			// In Debian Security Tracker, fixed_version == "0" denotes not-affected.
			if fixedVer == "0" {
				status = "not-affected"
				fixedVer = ""
			}

			if !includeNonActionable && (status == "not-affected" || status == "undetermined") {
				continue
			}

			triage := mapDebianTriageStatus(status, rel.NoDSA, rel.NoDSAReason)
			if triage != "fixed" {
				fixedVer = ""
			}

			pocket := inferDebianPocket(codename, fixedVer, rel.Repositories)
			refs := buildDebianReferences(issueID, issue.DebianBug)

			advisories = append(advisories, model.Advisory{
				ID:           issueID,
				SourcePkg:    srcPkg,
				Release:      codename,
				FixedVersion: fixedVer,
				Severity:     mapDebianUrgency(rel.Urgency),
				TriageStatus: triage,
				RequiresPro:  false,
				Pocket:       pocket,
				Description:  strings.TrimSpace(issue.Description),
				References:   refs,
			})
		}
	}

	sort.Slice(advisories, func(i, j int) bool {
		if advisories[i].SourcePkg != advisories[j].SourcePkg {
			return advisories[i].SourcePkg < advisories[j].SourcePkg
		}
		return advisories[i].ID < advisories[j].ID
	})

	return advisories, nil
}

func mapDebianUrgency(urgency string) model.Severity {
	u := strings.ToLower(strings.TrimSpace(urgency))
	u = strings.TrimRight(u, "*")
	u = strings.TrimSpace(u)

	switch u {
	case "high":
		return model.SeverityHigh
	case "medium":
		return model.SeverityMedium
	case "low":
		return model.SeverityLow
	case "unimportant":
		return model.SeverityNegligible
	case "not yet assigned", "end-of-life", "":
		return model.SeverityUnknown
	default:
		return model.SeverityUnknown
	}
}

func mapDebianTriageStatus(status, nodsa, nodsaReason string) string {
	switch status {
	case "resolved":
		return "fixed"
	case "not-affected":
		return "not-affected"
	case "undetermined":
		return "undetermined"
	case "open":
		reason := strings.ToLower(strings.TrimSpace(nodsaReason))
		if reason != "" {
			return reason
		}
		if strings.TrimSpace(nodsa) != "" {
			return "no-dsa"
		}
		return "open"
	default:
		return status
	}
}

func inferDebianPocket(codename, fixedVer string, repos map[string]string) string {
	if len(repos) == 0 {
		return ""
	}
	if secVer, ok := repos[codename+"-security"]; ok && secVer != "" {
		if fixedVer == "" || secVer == fixedVer {
			return "security"
		}
	}
	if ltsVer, ok := repos[codename+"-lts"]; ok && ltsVer != "" {
		return "lts"
	}
	if _, ok := repos[codename+"-security"]; ok {
		return "security"
	}
	if _, ok := repos[codename]; ok {
		return "main"
	}
	return ""
}

func buildDebianReferences(issueID string, debianBug int) []string {
	refs := []string{
		"https://security-tracker.debian.org/tracker/" + issueID,
	}
	if debianBug > 0 {
		refs = append(refs, fmt.Sprintf("https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=%d", debianBug))
	}
	return refs
}
