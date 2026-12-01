package eval

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/git-johnson/suture/internal/model"
	"pault.ag/go/debian/version"
)

// Result holds the complete output of Stage 4 evaluation.
type Result struct {
	Findings          []model.Finding
	UntrackedPackages []model.InstalledPkg
	Counts            model.StatusCounts
}

type kernelContext struct {
	bootedRelease string
	bootedVer     version.Version
	hasBootedVer  bool
}

// Evaluate compares installed packages against normalized advisories using dpkg version math
// and classifies every finding into fixable, blocked, unfixed, or untracked.
func Evaluate(host model.HostInfo, pkgs []model.InstalledPkg, advisories []model.Advisory) Result {
	bySource := make(map[string][]model.InstalledPkg)
	var untracked []model.InstalledPkg

	for _, pkg := range pkgs {
		if !pkg.IsOfficialOrigin {
			untracked = append(untracked, pkg)
			continue
		}
		src := pkg.SourceName
		if src == "" {
			src = pkg.Name
		}
		bySource[src] = append(bySource[src], pkg)
	}

	// Sort packages within each source group deterministically.
	for src := range bySource {
		sort.Slice(bySource[src], func(i, j int) bool {
			if bySource[src][i].Name != bySource[src][j].Name {
				return bySource[src][i].Name < bySource[src][j].Name
			}
			return bySource[src][i].Arch < bySource[src][j].Arch
		})
	}
	sort.Slice(untracked, func(i, j int) bool {
		if untracked[i].Name != untracked[j].Name {
			return untracked[i].Name < untracked[j].Name
		}
		return untracked[i].Arch < untracked[j].Arch
	})

	kctx := buildKernelContext(host, pkgs)

	var findings []model.Finding

	// Record untracked third-party / derivative packages explicitly.
	for _, pkg := range untracked {
		origin := pkg.CandidateOrigin
		if origin == "" {
			origin = "local"
		}
		findings = append(findings, model.Finding{
			Advisory: model.Advisory{
				ID:           "UNTRACKED",
				SourcePkg:    pkg.SourceName,
				Release:      host.Codename,
				Severity:     model.SeverityUnknown,
				TriageStatus: "untracked",
				Description:  fmt.Sprintf("Package %s (%s) is from non-official origin %q and not evaluated against %s security feeds", pkg.Name, pkg.Version, origin, host.BaseDistro),
			},
			State:        model.StateUntracked,
			AffectedPkgs: []model.InstalledPkg{pkg},
		})
	}

	codename := strings.ToLower(strings.TrimSpace(host.Codename))

	// Track which (ID, SourcePkg) pairs have an explicit FIPS edition advisory so FIPS-built
	// packages don't duplicate findings against the standard non-FIPS track.
	hasFIPSTrack := make(map[string]bool)
	for _, adv := range advisories {
		if isFIPSPocket(adv.Pocket) {
			hasFIPSTrack[adv.ID+"|"+adv.SourcePkg] = true
		}
	}

	for _, adv := range advisories {
		if adv.Release != "" && strings.ToLower(adv.Release) != codename {
			continue
		}
		if adv.TriageStatus == "not-affected" || adv.TriageStatus == "undetermined" {
			continue
		}

		installedBinaries, ok := bySource[adv.SourcePkg]
		if !ok || len(installedBinaries) == 0 {
			continue
		}

		advFindings := evaluateAdvisory(host, adv, installedBinaries, kctx, hasFIPSTrack[adv.ID+"|"+adv.SourcePkg])
		findings = append(findings, advFindings...)
	}

	SortFindings(findings)

	counts := Summarize(findings, len(pkgs))
	return Result{
		Findings:          findings,
		UntrackedPackages: untracked,
		Counts:            counts,
	}
}

func buildKernelContext(host model.HostInfo, pkgs []model.InstalledPkg) kernelContext {
	rel := strings.TrimSpace(host.KernelRelease)
	ctx := kernelContext{bootedRelease: rel}
	if rel == "" {
		return ctx
	}
	wantNames := []string{
		"linux-image-" + rel,
		"linux-image-unsigned-" + rel,
		"linux-modules-" + rel,
	}
	for _, want := range wantNames {
		for _, pkg := range pkgs {
			if pkg.Name == want {
				verStr := pkg.SourceVersion
				if verStr == "" {
					verStr = pkg.Version
				}
				if v, err := version.Parse(verStr); err == nil {
					ctx.bootedVer = v
					ctx.hasBootedVer = true
					return ctx
				}
			}
		}
	}
	return ctx
}

type stateKey struct {
	state  model.FindingState
	reason model.BlockReason
	pocket string
}

func evaluateAdvisory(host model.HostInfo, adv model.Advisory, binaries []model.InstalledPkg, kctx kernelContext, hasSiblingFIPS bool) []model.Finding {
	var fixedVer version.Version
	hasFixed := false
	if strings.TrimSpace(adv.FixedVersion) != "" {
		v, err := version.Parse(adv.FixedVersion)
		if err == nil {
			fixedVer = v
			hasFixed = true
		}
	}

	// Special handling for co-installed versioned Linux kernel ABI packages (e.g.
	// linux-image-6.8.0-149-generic alongside already-installed linux-image-6.8.0-151-generic).
	if hasFixed && isKernelSourcePkg(adv.SourcePkg) {
		if handled, kernelFindings := evaluateVersionedKernelAdvisory(adv, binaries, fixedVer, kctx); handled {
			return kernelFindings
		}
	}

	grouped := make(map[stateKey][]model.InstalledPkg)
	var keyOrder []stateKey

	for _, pkg := range binaries {
		if !advisoryMatchesPackageEdition(host, adv, pkg, hasSiblingFIPS) {
			continue
		}

		installedVer, ok := parseInstalledSourceVersion(pkg)
		if !ok {
			continue
		}

		if hasFixed {
			// Already patched if installedSourceVer >= fixedVer.
			if version.Compare(installedVer, fixedVer) >= 0 {
				continue
			}
		}

		effectivePocket := resolveEffectivePocket(adv, pkg)
		state, reason := classifyPackage(host, adv, effectivePocket, pkg, hasFixed, fixedVer)
		k := stateKey{state: state, reason: reason, pocket: effectivePocket}
		if _, exists := grouped[k]; !exists {
			keyOrder = append(keyOrder, k)
		}
		grouped[k] = append(grouped[k], pkg)
	}

	var out []model.Finding
	for _, k := range keyOrder {
		advCopy := adv
		if k.pocket != "" {
			advCopy.Pocket = k.pocket
		}
		out = append(out, model.Finding{
			Advisory:     advCopy,
			State:        k.state,
			BlockReason:  k.reason,
			AffectedPkgs: grouped[k],
		})
	}
	return out
}

// evaluateVersionedKernelAdvisory checks whether a fixed kernel version is already installed
// on disk alongside older co-installed ABI packages. If so:
//   - When the running kernel is already >= fixedVer, old leftover images are not vulnerable.
//   - When the running kernel is < fixedVer, the fix is already on disk and requires only a reboot.
func evaluateVersionedKernelAdvisory(adv model.Advisory, binaries []model.InstalledPkg, fixedVer version.Version, kctx kernelContext) (bool, []model.Finding) {
	var versioned []model.InstalledPkg
	hasFixedOnDisk := false

	for _, pkg := range binaries {
		if !isVersionedKernelPkg(pkg.Name) {
			continue
		}
		versioned = append(versioned, pkg)
		if v, ok := parseInstalledSourceVersion(pkg); ok {
			if version.Compare(v, fixedVer) >= 0 {
				hasFixedOnDisk = true
			}
		}
	}

	if len(versioned) == 0 || !hasFixedOnDisk {
		return false, nil
	}

	// A fixed kernel package from this source is already installed on disk!
	if kctx.hasBootedVer {
		if version.Compare(kctx.bootedVer, fixedVer) >= 0 {
			// Running kernel already has the fix; older co-installed ABI images are inactive leftovers.
			return true, nil
		}
		// Running kernel is older than fixedVer, while fixed kernel is already on disk -> reboot-required.
		var bootedPkgs []model.InstalledPkg
		for _, pkg := range versioned {
			if kctx.bootedRelease != "" && strings.HasSuffix(pkg.Name, "-"+kctx.bootedRelease) {
				bootedPkgs = append(bootedPkgs, pkg)
			}
		}
		if len(bootedPkgs) == 0 {
			for _, pkg := range versioned {
				if v, ok := parseInstalledSourceVersion(pkg); ok && version.Compare(v, fixedVer) < 0 {
					bootedPkgs = append(bootedPkgs, pkg)
				}
			}
		}
		return true, []model.Finding{
			{
				Advisory:     adv,
				State:        model.StateBlocked,
				BlockReason:  model.BlockRebootRequired,
				AffectedPkgs: bootedPkgs,
			},
		}
	}

	// If uname -r did not match an installed kernel package (e.g., container or custom kernel),
	// check whether any older versioned package matches bootedRelease.
	if kctx.bootedRelease != "" {
		var older []model.InstalledPkg
		for _, pkg := range versioned {
			if v, ok := parseInstalledSourceVersion(pkg); ok && version.Compare(v, fixedVer) < 0 {
				older = append(older, pkg)
			}
		}
		if len(older) > 0 {
			return true, []model.Finding{
				{
					Advisory:     adv,
					State:        model.StateBlocked,
					BlockReason:  model.BlockRebootRequired,
					AffectedPkgs: older,
				},
			}
		}
	}

	return true, nil
}

func isKernelSourcePkg(sourcePkg string) bool {
	s := strings.ToLower(strings.TrimSpace(sourcePkg))
	return s == "linux" || strings.HasPrefix(s, "linux-")
}

func isVersionedKernelPkg(name string) bool {
	prefixes := []string{
		"linux-image-unsigned-",
		"linux-image-",
		"linux-modules-extra-",
		"linux-modules-",
		"linux-headers-",
		"linux-tools-",
		"linux-buildinfo-",
		"linux-cloud-tools-",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			rest := name[len(p):]
			if len(rest) > 0 && unicode.IsDigit(rune(rest[0])) {
				return true
			}
		}
	}
	return false
}

func parseInstalledSourceVersion(pkg model.InstalledPkg) (version.Version, bool) {
	srcVerStr := pkg.SourceVersion
	if srcVerStr == "" {
		srcVerStr = pkg.Version
	}
	if v, err := version.Parse(srcVerStr); err == nil {
		return v, true
	}
	if v, err := version.Parse(pkg.Version); err == nil {
		return v, true
	}
	return version.Version{}, false
}

func isFIPSPocket(pocket string) bool {
	switch strings.ToLower(strings.TrimSpace(pocket)) {
	case "fips", "fips-updates", "fips-preview":
		return true
	default:
		return false
	}
}

func advisoryMatchesPackageEdition(host model.HostInfo, adv model.Advisory, pkg model.InstalledPkg, hasSiblingFIPS bool) bool {
	pocket := strings.ToLower(strings.TrimSpace(adv.Pocket))
	verLower := strings.ToLower(pkg.Version)
	nameLower := strings.ToLower(pkg.Name)

	switch pocket {
	case "fips", "fips-updates", "fips-preview":
		// FIPS / FIPS-updates advisories only apply to hosts with FIPS enabled or FIPS-built packages.
		return host.ProFIPSAttached || strings.Contains(verLower, "fips")
	case "realtime":
		return strings.Contains(nameLower, "realtime") || strings.Contains(verLower, "realtime")
	case "ros":
		return strings.Contains(nameLower, "ros-") || strings.Contains(verLower, "ros")
	case "anbox":
		return strings.Contains(nameLower, "anbox") || strings.Contains(verLower, "anbox")
	default:
		// If the package is a FIPS build and a dedicated FIPS track exists for this advisory,
		// evaluate it against the FIPS track instead of duplicating on the standard track.
		if hasSiblingFIPS && strings.Contains(verLower, "fips") {
			return false
		}
		return true
	}
}

func resolveEffectivePocket(adv model.Advisory, pkg model.InstalledPkg) string {
	if !adv.RequiresPro {
		return adv.Pocket
	}
	if adv.Pocket == "esm-apps" || adv.Pocket == "esm-infra" || adv.Pocket == "fips" || adv.Pocket == "fips-updates" || adv.Pocket == "fips-preview" || adv.Pocket == "realtime" || adv.Pocket == "ros" || adv.Pocket == "anbox" {
		return adv.Pocket
	}
	// Refine generic Ubuntu Pro pocket using the package's APT component.
	switch strings.ToLower(strings.TrimSpace(pkg.Component)) {
	case "universe", "multiverse":
		return "esm-apps"
	case "main", "restricted":
		return "esm-infra"
	default:
		if adv.Pocket != "" {
			return adv.Pocket
		}
		return "esm-infra"
	}
}

func isProAttachedForPocket(host model.HostInfo, pocket string) bool {
	if !host.ProESMAttached {
		return false
	}
	switch pocket {
	case "fips", "fips-updates", "fips-preview":
		return host.ProFIPSAttached
	}
	// If pocket-specific attachment info was detected from APT sources, enforce pocket match.
	if host.ProESMInfra || host.ProESMApps {
		switch pocket {
		case "esm-apps":
			return host.ProESMApps
		case "esm-infra":
			return host.ProESMInfra
		}
	}
	return true
}

// BinaryFixedVersion projects a source-package fixed version into the binary package's
// epoch when the installed binary carries a different epoch than its source package
// (e.g. bsdutils 1:2.39.3-9ubuntu6 built from util-linux 2.39.3-9ubuntu6).
func BinaryFixedVersion(pkg model.InstalledPkg, fixedVer version.Version) version.Version {
	if pkg.Version == "" || pkg.SourceVersion == "" || pkg.Version == pkg.SourceVersion {
		return fixedVer
	}
	binVer, binErr := version.Parse(pkg.Version)
	srcVer, srcErr := version.Parse(pkg.SourceVersion)
	if binErr != nil || srcErr != nil {
		return fixedVer
	}
	if binVer.Epoch != srcVer.Epoch && fixedVer.Epoch == srcVer.Epoch {
		adjusted := fixedVer
		adjusted.Epoch = binVer.Epoch
		return adjusted
	}
	return fixedVer
}

func classifyPackage(host model.HostInfo, adv model.Advisory, effectivePocket string, pkg model.InstalledPkg, hasFixed bool, fixedVer version.Version) (model.FindingState, model.BlockReason) {
	if !hasFixed {
		return model.StateUnfixed, model.BlockNone
	}

	// 1. Ubuntu Pro / ESM gated fix when required ESM pocket is not attached.
	if adv.RequiresPro && !isProAttachedForPocket(host, effectivePocket) {
		return model.StateBlocked, model.BlockUbuntuPro
	}

	// 2. Package held via apt-mark hold.
	if pkg.IsHeld {
		return model.StateBlocked, model.BlockHeld
	}

	// Project source fixed version into binary epoch space before comparing against binary APT candidates.
	binFixedVer := BinaryFixedVersion(pkg, fixedVer)

	// 3. When detailed apt-cache policy versions are available, check if any installable
	//    non-phased version satisfies binFixedVer (e.g., noble-security build even when a newer
	//    noble-updates build is phased), provided pinning isn't blocking it below binFixedVer.
	if len(pkg.AvailableVersions) > 0 && !pkg.IsPinned {
		hasInstallableFix := false
		hasPhasedFix := false
		for _, av := range pkg.AvailableVersions {
			if av.Priority < 0 {
				continue
			}
			v, err := version.Parse(av.Version)
			if err != nil {
				continue
			}
			if version.Compare(v, binFixedVer) >= 0 {
				if av.PhasedPercent > 0 && av.PhasedPercent < 100 {
					hasPhasedFix = true
				} else {
					hasInstallableFix = true
				}
			}
		}
		if hasInstallableFix {
			return model.StateFixable, model.BlockNone
		}
		if hasPhasedFix {
			return model.StateBlocked, model.BlockPhased
		}
	}

	// 4. Fallback / pinned check against APT candidate version.
	if pkg.CandidateVersion != "" {
		if candVer, err := version.Parse(pkg.CandidateVersion); err == nil {
			if version.Compare(candVer, binFixedVer) >= 0 {
				if pkg.PhasedPercent > 0 && pkg.PhasedPercent < 100 {
					return model.StateBlocked, model.BlockPhased
				}
				return model.StateFixable, model.BlockNone
			}
		}
	}

	// 5. Candidate is absent or below binFixedVer: distinguish APT pin vs stale/missing repo candidate.
	if pkg.IsPinned || hasRepoVersionAtLeast(pkg.PolicyVersions, binFixedVer) {
		return model.StateBlocked, model.BlockPinned
	}

	return model.StateBlocked, model.BlockRepoStale
}

func hasRepoVersionAtLeast(policyVersions []string, fixedVer version.Version) bool {
	for _, raw := range policyVersions {
		v, err := version.Parse(raw)
		if err != nil {
			continue
		}
		if version.Compare(v, fixedVer) >= 0 {
			return true
		}
	}
	return false
}

// SortFindings sorts findings deterministically by state priority, severity desc, source pkg, and advisory ID.
func SortFindings(findings []model.Finding) {
	stateOrder := func(s model.FindingState) int {
		switch s {
		case model.StateFixable:
			return 0
		case model.StateBlocked:
			return 1
		case model.StateUnfixed:
			return 2
		case model.StateUntracked:
			return 3
		default:
			return 4
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if stateOrder(a.State) != stateOrder(b.State) {
			return stateOrder(a.State) < stateOrder(b.State)
		}
		if a.Advisory.Severity.Rank() != b.Advisory.Severity.Rank() {
			return a.Advisory.Severity.Rank() > b.Advisory.Severity.Rank()
		}
		if a.Advisory.SourcePkg != b.Advisory.SourcePkg {
			return a.Advisory.SourcePkg < b.Advisory.SourcePkg
		}
		if a.Advisory.ID != b.Advisory.ID {
			return a.Advisory.ID < b.Advisory.ID
		}
		if a.BlockReason != b.BlockReason {
			return a.BlockReason < b.BlockReason
		}
		if len(a.AffectedPkgs) > 0 && len(b.AffectedPkgs) > 0 {
			return a.AffectedPkgs[0].Name < b.AffectedPkgs[0].Name
		}
		return len(a.AffectedPkgs) < len(b.AffectedPkgs)
	})
}

// Summarize aggregates finding counts by state and block reason.
func Summarize(findings []model.Finding, totalInstalled int) model.StatusCounts {
	counts := model.StatusCounts{
		BlockedByReason: make(map[string]int),
		TotalInstalled:  totalInstalled,
	}
	for _, f := range findings {
		switch f.State {
		case model.StateFixable:
			counts.Fixable++
		case model.StateBlocked:
			counts.Blocked++
			reason := string(f.BlockReason)
			if reason == "" {
				reason = "unknown"
			}
			counts.BlockedByReason[reason]++
		case model.StateUnfixed:
			counts.Unfixed++
		case model.StateUntracked:
			if len(f.AffectedPkgs) > 0 {
				counts.Untracked += len(f.AffectedPkgs)
			} else {
				counts.Untracked++
			}
		}
	}
	if len(counts.BlockedByReason) == 0 {
		counts.BlockedByReason = nil
	}
	return counts
}

// FilterOptions specifies filtering criteria shared across `suture list` and `suture upgrade`.
type FilterOptions struct {
	States      map[model.FindingState]bool
	MinSeverity model.Severity
	CVEs        []string
	Advisories  []string
}

// FilterFindings applies state, severity, CVE, and advisory ID filters to findings.
func FilterFindings(findings []model.Finding, opts FilterOptions) []model.Finding {
	idFilters := make([]string, 0, len(opts.CVEs)+len(opts.Advisories))
	for _, id := range opts.CVEs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			idFilters = append(idFilters, trimmed)
		}
	}
	for _, id := range opts.Advisories {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			idFilters = append(idFilters, trimmed)
		}
	}

	var matched []model.Finding
	for _, f := range findings {
		if len(opts.States) > 0 && !opts.States[f.State] {
			continue
		}
		if f.State != model.StateUntracked && opts.MinSeverity != "" && opts.MinSeverity != model.SeverityUnknown {
			if !f.Advisory.Severity.MeetsMin(opts.MinSeverity) {
				continue
			}
		}
		if len(idFilters) > 0 {
			if !matchesAnyID(f.Advisory, idFilters) {
				continue
			}
		}
		matched = append(matched, f)
	}
	return matched
}

// CountExcludedUnknown returns the number of non-untracked findings that matched all state,
// CVE, and advisory filters in opts but were excluded solely because opts.MinSeverity was set
// and the advisory has SeverityUnknown (common on Debian where most CVEs are "not yet assigned").
func CountExcludedUnknown(findings []model.Finding, opts FilterOptions) int {
	if opts.MinSeverity == "" || opts.MinSeverity == model.SeverityUnknown {
		return 0
	}

	idFilters := make([]string, 0, len(opts.CVEs)+len(opts.Advisories))
	for _, id := range opts.CVEs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			idFilters = append(idFilters, trimmed)
		}
	}
	for _, id := range opts.Advisories {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			idFilters = append(idFilters, trimmed)
		}
	}

	count := 0
	for _, f := range findings {
		if f.State == model.StateUntracked {
			continue
		}
		if len(opts.States) > 0 && !opts.States[f.State] {
			continue
		}
		if len(idFilters) > 0 && !matchesAnyID(f.Advisory, idFilters) {
			continue
		}
		if f.Advisory.Severity == model.SeverityUnknown {
			count++
		}
	}
	return count
}

func matchesAnyID(adv model.Advisory, ids []string) bool {
	for _, id := range ids {
		if adv.MatchesID(id) {
			return true
		}
	}
	return false
}
