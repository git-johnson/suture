package apt

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/git-johnson/suture/internal/model"
)

const (
	// PolicyBatchSize caps the number of packages passed per `apt-cache policy` call to avoid ARG_MAX.
	PolicyBatchSize = 500

	dpkgQueryFormat = `${Package}\t${Architecture}\t${Version}\t${source:Package}\t${source:Version}\t${Status}\n`
)

var (
	phasedRe = regexp.MustCompile(`\(phased\s+(\d+)%\)`)
)

// InventoryCollector gathers local package, hold, candidate, origin, and phasing data from APT/dpkg.
type InventoryCollector struct {
	Runner         CommandRunner
	TrustedOrigins []string
	BatchSize      int
}

// NewInventoryCollector creates an InventoryCollector using the given CommandRunner.
func NewInventoryCollector(runner CommandRunner, trustedOrigins []string) *InventoryCollector {
	return &InventoryCollector{
		Runner:         runner,
		TrustedOrigins: trustedOrigins,
		BatchSize:      PolicyBatchSize,
	}
}

// Collect runs dpkg-query, apt-mark showhold, and batched apt-cache policy to produce InstalledPkg entries.
func (c *InventoryCollector) Collect(ctx context.Context, host model.HostInfo) ([]model.InstalledPkg, error) {
	dpkgRes, err := c.Runner.Run(ctx, "dpkg-query", "-W", "-f="+dpkgQueryFormat)
	if err != nil {
		return nil, fmt.Errorf("dpkg-query failed: %w (stderr: %s)", err, strings.TrimSpace(dpkgRes.Stderr))
	}

	pkgs := ParseDpkgQuery(dpkgRes.Stdout)
	if len(pkgs) == 0 {
		return pkgs, nil
	}

	// Query held packages via apt-mark showhold.
	holdRes, err := c.Runner.Run(ctx, "apt-mark", "showhold")
	if err != nil {
		return nil, fmt.Errorf("apt-mark showhold failed: %w (stderr: %s)", err, strings.TrimSpace(holdRes.Stderr))
	}
	heldSet := ParseAptMarkHold(holdRes.Stdout)
	for i := range pkgs {
		if heldSet[pkgs[i].Name] || heldSet[pkgs[i].Name+":"+pkgs[i].Arch] {
			pkgs[i].IsHeld = true
		}
	}

	// Count occurrences of package names to detect multi-arch duplicates.
	nameCounts := make(map[string]int, len(pkgs))
	for _, p := range pkgs {
		nameCounts[p.Name]++
	}

	// Build apt-cache policy query list.
	queryNames := make([]string, len(pkgs))
	for i, p := range pkgs {
		if nameCounts[p.Name] > 1 && p.Arch != "" && p.Arch != "all" {
			queryNames[i] = p.Name + ":" + p.Arch
		} else {
			queryNames[i] = p.Name
		}
	}

	batchSize := c.BatchSize
	if batchSize <= 0 {
		batchSize = PolicyBatchSize
	}

	policies := make(map[string]PolicyInfo, len(pkgs))
	for start := 0; start < len(queryNames); start += batchSize {
		end := start + batchSize
		if end > len(queryNames) {
			end = len(queryNames)
		}
		args := append([]string{"policy"}, queryNames[start:end]...)
		res, err := c.Runner.Run(ctx, "apt-cache", args...)
		if err != nil {
			return nil, fmt.Errorf("apt-cache policy failed: %w (stderr: %s)", err, strings.TrimSpace(res.Stderr))
		}
		parsed := ParseAptCachePolicy(res.Stdout)
		for k, v := range parsed {
			policies[k] = v
		}
	}

	for i := range pkgs {
		p := &pkgs[i]
		pol, ok := policies[p.Name+":"+p.Arch]
		if !ok {
			pol, ok = policies[p.Name]
		}
		if !ok {
			continue
		}
		applyPolicy(p, pol, host.BaseDistro, c.TrustedOrigins)
	}

	return pkgs, nil
}

// ParseDpkgQuery parses the tab-delimited output of dpkg-query and filters to installed packages.
func ParseDpkgQuery(output string) []model.InstalledPkg {
	var pkgs []model.InstalledPkg
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 6 {
			continue
		}
		status := strings.TrimSpace(parts[5])
		isHeldStatus := status == "hold ok installed"
		if status != "install ok installed" && !isHeldStatus {
			continue
		}
		name := strings.TrimSpace(parts[0])
		arch := strings.TrimSpace(parts[1])
		ver := strings.TrimSpace(parts[2])
		srcName := strings.TrimSpace(parts[3])
		srcVer := strings.TrimSpace(parts[4])

		if srcName == "" {
			srcName = name
		}
		if srcVer == "" {
			srcVer = ver
		}

		pkgs = append(pkgs, model.InstalledPkg{
			Name:          name,
			Arch:          arch,
			Version:       ver,
			SourceName:    srcName,
			SourceVersion: srcVer,
			IsHeld:        isHeldStatus,
		})
	}
	return pkgs
}

// ParseAptMarkHold parses newline-separated held package names from `apt-mark showhold`.
func ParseAptMarkHold(output string) map[string]bool {
	held := make(map[string]bool)
	for _, line := range strings.Split(output, "\n") {
		pkg := strings.TrimSpace(line)
		if pkg != "" {
			held[pkg] = true
		}
	}
	return held
}

// PolicyVersionEntry represents a single version in an apt-cache policy version table.
type PolicyVersionEntry struct {
	Version       string
	Priority      int
	PhasedPercent int
	Origins       []string // Repository URIs (excluding dpkg status file)
	Components    []string // APT components parsed from suite/component (e.g. "main", "universe")
	HasDpkgStatus bool
}

// PolicyInfo holds parsed `apt-cache policy` details for one package.
type PolicyInfo struct {
	Name       string
	Installed  string
	Candidate  string
	PackagePin string
	Versions   []PolicyVersionEntry
}

// ParseAptCachePolicy parses the output of `apt-cache policy <pkgs...>`.
func ParseAptCachePolicy(output string) map[string]PolicyInfo {
	result := make(map[string]PolicyInfo)
	lines := strings.Split(output, "\n")

	var current *PolicyInfo
	inVersionTable := false
	var currentVer *PolicyVersionEntry

	flush := func() {
		if current != nil {
			if currentVer != nil {
				current.Versions = append(current.Versions, *currentVer)
				currentVer = nil
			}
			result[current.Name] = *current
			current = nil
		}
		inVersionTable = false
	}

	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}

		// Package header starts at column 0 and ends with ':'
		if len(line) > 1 && line[0] != ' ' && line[0] != '\t' && strings.HasSuffix(line, ":") {
			flush()
			pkgName := strings.TrimSuffix(line, ":")
			current = &PolicyInfo{Name: pkgName}
			continue
		}

		if current == nil {
			continue
		}

		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "Installed:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "Installed:"))
			if val != "(none)" {
				current.Installed = val
			}
			inVersionTable = false
			continue
		}
		if strings.HasPrefix(trimmed, "Candidate:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "Candidate:"))
			if val != "(none)" {
				current.Candidate = val
			}
			inVersionTable = false
			continue
		}
		if strings.HasPrefix(trimmed, "Package pin:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "Package pin:"))
			if val != "(not found)" && val != "" {
				current.PackagePin = val
			}
			inVersionTable = false
			continue
		}
		if strings.HasPrefix(trimmed, "Version table:") {
			inVersionTable = true
			continue
		}

		if !inVersionTable {
			continue
		}

		// Inside Version table:
		// Origin lines are heavily indented (8+ spaces): "        500 http://deb.debian.org/debian bookworm/main amd64 Packages"
		// Version lines are indented with " *** " or "     " (5 spaces): "     3.0.13-1~deb12u1 500"
		if strings.HasPrefix(line, "        ") || strings.HasPrefix(line, "\t\t") {
			if currentVer == nil {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				uri := fields[1]
				if uri == "/var/lib/dpkg/status" || strings.HasPrefix(uri, "/") {
					currentVer.HasDpkgStatus = true
				} else {
					currentVer.Origins = append(currentVer.Origins, uri)
					if len(fields) >= 3 {
						if comp := extractAPTComponent(fields[2]); comp != "" {
							currentVer.Components = append(currentVer.Components, comp)
						}
					}
				}
			}
			continue
		}

		// Otherwise treat as a version entry line.
		if currentVer != nil {
			current.Versions = append(current.Versions, *currentVer)
		}
		entry := parsePolicyVersionLine(trimmed)
		if entry.Version != "" {
			currentVer = &entry
		} else {
			currentVer = nil
		}
	}

	flush()
	return result
}

func parsePolicyVersionLine(trimmed string) PolicyVersionEntry {
	// Strip leading "***" marker for installed version.
	s := strings.TrimSpace(strings.TrimPrefix(trimmed, "***"))

	var phasedPct int
	if m := phasedRe.FindStringSubmatch(s); len(m) == 2 {
		if pct, err := strconv.Atoi(m[1]); err == nil {
			phasedPct = pct
		}
		s = strings.TrimSpace(phasedRe.ReplaceAllString(s, ""))
	}

	fields := strings.Fields(s)
	if len(fields) == 0 {
		return PolicyVersionEntry{}
	}

	entry := PolicyVersionEntry{
		Version:       fields[0],
		PhasedPercent: phasedPct,
	}
	if len(fields) >= 2 {
		if prio, err := strconv.Atoi(fields[1]); err == nil {
			entry.Priority = prio
		}
	}
	return entry
}

func applyPolicy(pkg *model.InstalledPkg, pol PolicyInfo, baseDistro string, trustedOrigins []string) {
	pkg.CandidateVersion = pol.Candidate

	if pol.PackagePin != "" {
		pkg.IsPinned = true
	}

	var candidateEntry *PolicyVersionEntry
	var installedEntry *PolicyVersionEntry

	for i := range pol.Versions {
		v := &pol.Versions[i]
		if len(v.Origins) > 0 {
			pkg.PolicyVersions = append(pkg.PolicyVersions, v.Version)
			_, official := classifyOrigins(v.Origins, baseDistro, trustedOrigins)
			comp := firstNonEmptySlice(v.Components)
			pkg.AvailableVersions = append(pkg.AvailableVersions, model.AvailableVersion{
				Version:       v.Version,
				Priority:      v.Priority,
				PhasedPercent: v.PhasedPercent,
				IsOfficial:    official,
				Component:     comp,
			})
		}
		if pol.Candidate != "" && v.Version == pol.Candidate && candidateEntry == nil {
			candidateEntry = v
		}
		if v.Version == pkg.Version && installedEntry == nil {
			installedEntry = v
		}
	}

	// Pick the primary entry to inspect origin/phasing: prefer candidate, fallback to installed.
	targetEntry := candidateEntry
	if targetEntry == nil {
		targetEntry = installedEntry
	}

	if targetEntry != nil {
		pkg.PhasedPercent = targetEntry.PhasedPercent
		originLabel, official := classifyOrigins(targetEntry.Origins, baseDistro, trustedOrigins)
		pkg.CandidateOrigin = originLabel
		pkg.IsOfficialOrigin = official
		pkg.Component = firstNonEmptySlice(targetEntry.Components)
		if pkg.Component == "" && installedEntry != nil {
			pkg.Component = firstNonEmptySlice(installedEntry.Components)
		}
	} else {
		pkg.CandidateOrigin = "local"
		pkg.IsOfficialOrigin = false
	}

	// Check if pinning is holding back a higher version in the version table.
	// If any version has a lower priority than the candidate (e.g., negative or pin-downgraded)
	// or candidate has priority > 500 (pinned) and another repo version exists, mark IsPinned.
	if candidateEntry != nil && candidateEntry.Priority > 500 {
		pkg.IsPinned = true
	}
	for _, v := range pol.Versions {
		if v.Priority < 0 {
			pkg.IsPinned = true
			break
		}
	}
}

func extractAPTComponent(suiteComponent string) string {
	// Format in apt-cache policy is typically "<suite>/<component>", e.g. "noble-updates/universe" or "bookworm/main".
	if _, comp, ok := strings.Cut(suiteComponent, "/"); ok {
		return strings.ToLower(strings.TrimSpace(comp))
	}
	return ""
}

func firstNonEmptySlice(items []string) string {
	for _, s := range items {
		if s != "" {
			return s
		}
	}
	return ""
}

func classifyOrigins(uris []string, baseDistro string, trustedOrigins []string) (string, bool) {
	if len(uris) == 0 {
		return "local", false
	}

	firstHost := ""
	for _, rawURI := range uris {
		host := extractOriginHost(rawURI)
		if firstHost == "" {
			firstHost = host
		}
		if matchesTrustedOrigins(rawURI, host, trustedOrigins) {
			if baseDistro == "debian" {
				return "Debian", true
			}
			if baseDistro == "ubuntu" {
				return "Ubuntu", true
			}
			return host, true
		}
		if label, ok := matchOfficialDistroOrigin(host, baseDistro); ok {
			return label, true
		}
	}

	if firstHost == "" {
		return "unknown", false
	}
	return firstHost, false
}

func extractOriginHost(rawURI string) string {
	u, err := url.Parse(rawURI)
	if err != nil {
		return rawURI
	}
	if u.Host != "" {
		return strings.ToLower(u.Hostname())
	}
	return strings.ToLower(rawURI)
}

func matchesTrustedOrigins(rawURI, host string, trustedOrigins []string) bool {
	lowerURI := strings.ToLower(rawURI)
	for _, t := range trustedOrigins {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		if host == t || strings.HasSuffix(host, "."+t) || strings.HasPrefix(lowerURI, t) {
			return true
		}
	}
	return false
}

func matchOfficialDistroOrigin(host, baseDistro string) (string, bool) {
	switch baseDistro {
	case "debian":
		if isOfficialDebianHost(host) {
			return "Debian", true
		}
	case "ubuntu":
		if isOfficialUbuntuHost(host) {
			return "Ubuntu", true
		}
	}
	return "", false
}

func isOfficialDebianHost(host string) bool {
	if host == "" {
		return false
	}
	exact := []string{
		"deb.debian.org",
		"security.debian.org",
		"archive.debian.org",
		"snapshot.debian.org",
		"debian.map.fastlydns.net",
		"cdn-fastly.deb.debian.org",
		"security-cdn.debian.org",
	}
	for _, d := range exact {
		if host == d {
			return true
		}
	}
	if strings.HasSuffix(host, ".debian.org") && (strings.HasPrefix(host, "ftp.") || strings.HasPrefix(host, "deb.") || strings.HasPrefix(host, "security.")) {
		return true
	}
	return false
}

func isOfficialUbuntuHost(host string) bool {
	if host == "" {
		return false
	}
	exact := []string{
		"archive.ubuntu.com",
		"security.ubuntu.com",
		"ports.ubuntu.com",
		"esm.ubuntu.com",
		"old-releases.ubuntu.com",
		"changelogs.ubuntu.com",
	}
	for _, u := range exact {
		if host == u {
			return true
		}
	}
	if strings.HasSuffix(host, ".archive.ubuntu.com") || strings.HasSuffix(host, ".ports.ubuntu.com") {
		return true
	}
	return false
}
