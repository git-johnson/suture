package feed

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/git-johnson/suture/internal/model"
)

const (
	DefaultDebianTrackerURL = "https://security-tracker.debian.org/tracker/data/json"
	debianCacheFile         = "debian-tracker.json"
)

// DebianProvider fetches and parses the Debian Security Tracker JSON feed.
type DebianProvider struct {
	SourceURL string
	Cache     *Cache
	Client    *http.Client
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

// Sync fetches the Debian Security Tracker JSON using conditional GET and updates the local cache.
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
	return advisories, meta, nil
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
