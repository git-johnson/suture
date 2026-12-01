package model

import (
	"fmt"
	"strings"
	"time"
)

type SupportTier string

const (
	TierNative    SupportTier = "tier1"
	TierInherited SupportTier = "tier2"
)

type HostInfo struct {
	DistroID       string      `json:"distro_id"`                  // e.g., "debian", "ubuntu", "proxmox"
	BaseDistro     string      `json:"base_distro"`                // "debian" or "ubuntu"
	Codename       string      `json:"codename"`                   // e.g., "bookworm", "noble"
	Arch           string      `json:"arch"`                       // e.g., "amd64", "arm64"
	KernelRelease  string      `json:"kernel_release,omitempty"`   // Running kernel from `uname -r`
	Tier           SupportTier `json:"tier"`
	ProESMAttached  bool        `json:"pro_esm_attached"`           // True if esm.ubuntu.com sources are active
	ProESMInfra     bool        `json:"-"`                          // True if esm-infra pocket is configured
	ProESMApps      bool        `json:"-"`                          // True if esm-apps pocket is configured
	ProFIPSAttached bool        `json:"-"`                          // True if Ubuntu Pro FIPS / FIPS-updates pocket is configured
}

type Severity string

const (
	SeverityCritical   Severity = "critical"
	SeverityHigh       Severity = "high"
	SeverityMedium     Severity = "medium"
	SeverityLow        Severity = "low"
	SeverityNegligible Severity = "negligible"
	SeverityUnknown    Severity = "unknown"
)

// Rank returns a numeric severity rank for comparison and sorting (higher is more severe).
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityNegligible:
		return 1
	default:
		return 0
	}
}

// MeetsMin returns true if s is at least as severe as min.
func (s Severity) MeetsMin(min Severity) bool {
	if min == "" || min == SeverityUnknown {
		return true
	}
	return s.Rank() >= min.Rank()
}

// ParseSeverity normalizes a user-supplied or feed severity string.
func ParseSeverity(raw string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return SeverityCritical, nil
	case "high":
		return SeverityHigh, nil
	case "medium":
		return SeverityMedium, nil
	case "low":
		return SeverityLow, nil
	case "negligible", "unimportant":
		return SeverityNegligible, nil
	case "unknown", "none", "":
		return SeverityUnknown, nil
	default:
		return SeverityUnknown, fmt.Errorf("invalid severity %q (valid: critical, high, medium, low, negligible, unknown)", raw)
	}
}

type Advisory struct {
	ID           string   `json:"id"`                     // Canonical ID: CVE-..., DSA-..., USN-...
	Aliases      []string `json:"aliases,omitempty"`      // Related CVE/DSA/USN IDs
	SourcePkg    string   `json:"source_pkg"`
	Release      string   `json:"release"`                // Distro codename
	FixedVersion string   `json:"fixed_version,omitempty"`
	Severity     Severity `json:"severity"`
	TriageStatus string   `json:"triage_status"`          // "fixed", "open", "no-dsa", "postponed", "not-affected"
	RequiresPro  bool     `json:"requires_pro"`           // Ubuntu Pro / ESM gated fix
	Pocket       string   `json:"pocket,omitempty"`       // "security", "updates", "esm-infra", "esm-apps"
	Description  string   `json:"description,omitempty"`
	References   []string `json:"references,omitempty"`
}

// MatchesID returns true if id matches the advisory's canonical ID or any alias (case-insensitive).
func (a Advisory) MatchesID(id string) bool {
	target := strings.ToUpper(strings.TrimSpace(id))
	if target == "" {
		return false
	}
	if strings.ToUpper(a.ID) == target {
		return true
	}
	for _, alias := range a.Aliases {
		if strings.ToUpper(alias) == target {
			return true
		}
	}
	return false
}

// AvailableVersion represents a single candidate/repository version reported by `apt-cache policy`.
type AvailableVersion struct {
	Version       string
	Priority      int
	PhasedPercent int
	IsOfficial    bool
	Component     string // e.g., "main", "universe", "restricted", "multiverse"
}

type InstalledPkg struct {
	Name              string             `json:"name"`
	Arch              string             `json:"arch"`
	Version           string             `json:"version"`
	SourceName        string             `json:"source_name"`
	SourceVersion     string             `json:"source_version"`
	CandidateVersion  string             `json:"candidate_version,omitempty"`
	CandidateOrigin   string             `json:"candidate_origin,omitempty"` // e.g., "Debian", "Ubuntu", or third-party host
	Component         string             `json:"component,omitempty"`        // e.g., "main", "universe"
	IsOfficialOrigin  bool               `json:"is_official_origin"`
	IsHeld            bool               `json:"is_held"`
	PhasedPercent     int                `json:"phased_percent,omitempty"`   // >0 if APT reports "(phased XX%)"
	IsPinned          bool               `json:"is_pinned,omitempty"`        // True if APT pinning restricts candidate
	PolicyVersions    []string           `json:"-"`                          // All repo versions seen in apt-cache policy
	AvailableVersions []AvailableVersion `json:"-"`                          // Detailed repo version entries from apt-cache policy
}

type FindingState string

const (
	StateFixable   FindingState = "fixable"
	StateBlocked   FindingState = "blocked"
	StateUnfixed   FindingState = "unfixed"
	StateUntracked FindingState = "untracked"
)

type BlockReason string

const (
	BlockNone           BlockReason = ""
	BlockHeld           BlockReason = "apt-hold"
	BlockPinned         BlockReason = "apt-pin"
	BlockPhased         BlockReason = "phased-update"
	BlockUbuntuPro      BlockReason = "requires-ubuntu-pro"
	BlockRepoStale      BlockReason = "candidate-below-fix"
	BlockRebootRequired BlockReason = "reboot-required"
)

type Finding struct {
	Advisory     Advisory       `json:"advisory"`
	State        FindingState   `json:"state"`
	BlockReason  BlockReason    `json:"block_reason,omitempty"`
	AffectedPkgs []InstalledPkg `json:"affected_packages"`
}

type PackageChange struct {
	Name       string   `json:"name"`
	Arch       string   `json:"arch,omitempty"`
	FromVer    string   `json:"from_version,omitempty"`
	ToVer      string   `json:"to_version,omitempty"`
	Action     string   `json:"action"`               // "upgrade", "install", "remove"
	Transitive bool     `json:"transitive"`           // True if pulled in as a dependency, not directly targeted
	Reason     string   `json:"reason,omitempty"`     // "direct", "required-dependency", "removal"
	Resolves   []string `json:"resolves,omitempty"`   // Advisory/CVE IDs resolved by this package
}

type UpgradePlan struct {
	Host                    HostInfo        `json:"host"`
	FeedUpdatedAt           time.Time       `json:"feed_updated_at"`
	VersionPolicy           string          `json:"version_policy,omitempty"` // "minimum" or "latest"
	DirectTargets           []string        `json:"direct_targets"`
	Changes                 []PackageChange `json:"changes"`
	ResolvedIDs             []string        `json:"resolved_ids"`
	SkippedBlocked          []Finding       `json:"skipped_blocked,omitempty"`
	ExcludedUnknownSeverity int             `json:"excluded_unknown_severity,omitempty"`
	HasRemovals             bool            `json:"has_removals,omitempty"`
	SafetyWarnings          []string        `json:"safety_warnings,omitempty"`
	RebootRequired          bool            `json:"reboot_required"`
}

// FeedMetadata tracks feed cache freshness and HTTP validation headers.
type FeedMetadata struct {
	BaseDistro   string    `json:"base_distro"`
	Release      string    `json:"release"`
	SourceURL    string    `json:"source_url"`
	UpdatedAt    time.Time `json:"updated_at"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	NotModified  bool      `json:"not_modified,omitempty"`
	RecordCount  int       `json:"record_count"`
}

// StatusCounts summarizes findings by state and block reason.
type StatusCounts struct {
	Fixable        int            `json:"fixable"`
	Blocked        int            `json:"blocked"`
	BlockedByReason map[string]int `json:"blocked_by_reason,omitempty"`
	Unfixed        int            `json:"unfixed"`
	Untracked      int            `json:"untracked"`
	TotalInstalled int            `json:"total_installed"`
}

// StatusReport is the structured output for `suture status`.
type StatusReport struct {
	Host           HostInfo     `json:"host"`
	Feed           FeedMetadata `json:"feed"`
	FeedStale      bool         `json:"feed_stale"`
	Counts         StatusCounts `json:"counts"`
	RebootRequired bool         `json:"reboot_required"`
}

// ListReport is the structured output for `suture list`.
type ListReport struct {
	Host                    HostInfo  `json:"host"`
	FeedUpdatedAt           time.Time `json:"feed_updated_at"`
	Findings                []Finding `json:"findings"`
	FixableCount            int       `json:"fixable_count"`
	ExcludedUnknownSeverity int       `json:"excluded_unknown_severity,omitempty"`
}

// SyncReport is the structured output for `suture sync`.
type SyncReport struct {
	Host       HostInfo     `json:"host"`
	AptUpdated bool         `json:"apt_updated"`
	Feed       FeedMetadata `json:"feed"`
}

// InfoReport is the structured output for `suture info <ID>`.
type InfoReport struct {
	Query     string     `json:"query"`
	Host      HostInfo   `json:"host"`
	Findings  []Finding  `json:"findings"`
	NotAffected []Advisory `json:"not_affected,omitempty"`
}

// UpgradeResult is the structured output for `suture upgrade`.
type UpgradeResult struct {
	DryRun         bool        `json:"dry_run"`
	Applied        bool        `json:"applied"`
	Verified       bool        `json:"verified,omitempty"`
	Plan           UpgradePlan `json:"plan"`
	RebootRequired bool        `json:"reboot_required"`
	RebootPkgs     []string    `json:"reboot_packages,omitempty"`
}
