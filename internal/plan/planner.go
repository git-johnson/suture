package plan

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/git-johnson/suture/internal/eval"
	"github.com/git-johnson/suture/internal/model"
	"pault.ag/go/debian/version"
)

const (
	VersionPolicyMinimum = "minimum"
	VersionPolicyLatest  = "latest"
)

// Simulator computes the APT dependency blast radius for a set of direct package targets.
type Simulator interface {
	SimulateUpgrade(ctx context.Context, targets []string) ([]model.PackageChange, error)
}

// Options controls which findings are included in an upgrade plan and how target versions are selected.
type Options struct {
	MinSeverity model.Severity
	CVEs        []string
	Advisories  []string
	UseLatest   bool // When false (default), resolve minimum installable fixed version; when true, use APT candidate.
}

type targetAccumulator struct {
	pkg          model.InstalledPkg
	minFixedVer  version.Version
	hasMinFixed  bool
	advisoryIDs  map[string]bool
	targetSpec   string
	expectedVer  string
}

// Build filters evaluated findings, expands fixable advisories into explicit versioned binary
// targets (minimum fixed version by default), simulates the APT blast radius, verifies solver
// safety constraints, and collects any matching blocked findings.
func Build(
	ctx context.Context,
	host model.HostInfo,
	feedUpdatedAt time.Time,
	findings []model.Finding,
	opts Options,
	sim Simulator,
) (model.UpgradePlan, error) {
	filterOpts := eval.FilterOptions{
		States: map[model.FindingState]bool{
			model.StateFixable: true,
			model.StateBlocked: true,
		},
		MinSeverity: opts.MinSeverity,
		CVEs:        opts.CVEs,
		Advisories:  opts.Advisories,
	}
	matching := eval.FilterFindings(findings, filterOpts)
	excludedUnknown := eval.CountExcludedUnknown(findings, filterOpts)

	targetsByKey := make(map[string]*targetAccumulator)
	resolvedIDSet := make(map[string]bool)
	var skippedBlocked []model.Finding

	for _, f := range matching {
		switch f.State {
		case model.StateFixable:
			resolvedIDSet[f.Advisory.ID] = true
			var fixedVer version.Version
			hasFixed := false
			if f.Advisory.FixedVersion != "" {
				if v, err := version.Parse(f.Advisory.FixedVersion); err == nil {
					fixedVer = v
					hasFixed = true
				}
			}
			for _, pkg := range f.AffectedPkgs {
				key := packageKey(pkg)
				acc, ok := targetsByKey[key]
				if !ok {
					acc = &targetAccumulator{
						pkg:         pkg,
						advisoryIDs: make(map[string]bool),
					}
					targetsByKey[key] = acc
				}
				acc.advisoryIDs[f.Advisory.ID] = true
				if hasFixed {
					if !acc.hasMinFixed || version.Compare(fixedVer, acc.minFixedVer) > 0 {
						acc.minFixedVer = fixedVer
						acc.hasMinFixed = true
					}
				}
			}
		case model.StateBlocked:
			skippedBlocked = append(skippedBlocked, f)
		}
	}

	// Resolve exact target spec (pkg:arch=version or pkg=version) for each target package.
	directTargets := make([]string, 0, len(targetsByKey))
	directByFullName := make(map[string]*targetAccumulator, len(targetsByKey))
	directByBaseName := make(map[string]*targetAccumulator, len(targetsByKey))

	for _, acc := range targetsByKey {
		chosenVer := resolveTargetVersion(acc.pkg, acc.minFixedVer, acc.hasMinFixed, opts.UseLatest)
		acc.expectedVer = chosenVer
		acc.targetSpec = formatTargetSpec(acc.pkg, chosenVer)
		directTargets = append(directTargets, acc.targetSpec)
		directByFullName[packageKey(acc.pkg)] = acc
		if _, exists := directByBaseName[acc.pkg.Name]; !exists {
			directByBaseName[acc.pkg.Name] = acc
		}
	}
	sort.Strings(directTargets)

	resolvedIDs := sortedKeys(resolvedIDSet)
	eval.SortFindings(skippedBlocked)

	policy := VersionPolicyMinimum
	if opts.UseLatest {
		policy = VersionPolicyLatest
	}

	var changes []model.PackageChange
	var safetyWarnings []string
	hasRemovals := false

	if len(directTargets) > 0 && sim != nil {
		var err error
		changes, err = sim.SimulateUpgrade(ctx, directTargets)
		if err != nil {
			return model.UpgradePlan{}, err
		}

		matchedTargets := make(map[string]bool, len(targetsByKey))

		for i := range changes {
			ch := &changes[i]
			acc := matchDirectTarget(ch.Name, directByFullName, directByBaseName)

			if ch.Action == "remove" {
				hasRemovals = true
				ch.Transitive = acc == nil
				ch.Reason = "removal"
				safetyWarnings = append(safetyWarnings, fmt.Sprintf("APT solver proposes removing %s (%s)", ch.Name, ch.FromVer))
				continue
			}

			if acc != nil {
				matchedTargets[packageKey(acc.pkg)] = true
				ch.Transitive = false
				ch.Reason = "direct"
				ch.Resolves = sortedKeys(acc.advisoryIDs)
				if acc.expectedVer != "" && ch.ToVer != "" && ch.ToVer != acc.expectedVer {
					safetyWarnings = append(safetyWarnings, fmt.Sprintf("unexpected version for %s: requested %s, APT resolved %s", ch.Name, acc.expectedVer, ch.ToVer))
				}
			} else {
				ch.Transitive = true
				ch.Reason = "required-dependency"
			}
		}

		// Verify every direct target appeared in APT's simulated transaction.
		for key, acc := range targetsByKey {
			if !matchedTargets[key] {
				safetyWarnings = append(safetyWarnings, fmt.Sprintf("direct target %s was not upgraded in APT simulation", acc.targetSpec))
			}
		}
		sort.Strings(safetyWarnings)
	}

	if changes == nil {
		changes = []model.PackageChange{}
	}

	return model.UpgradePlan{
		Host:                    host,
		FeedUpdatedAt:           feedUpdatedAt,
		VersionPolicy:           policy,
		DirectTargets:           directTargets,
		Changes:                 changes,
		ResolvedIDs:             resolvedIDs,
		SkippedBlocked:          skippedBlocked,
		ExcludedUnknownSeverity: excludedUnknown,
		HasRemovals:             hasRemovals,
		SafetyWarnings:          safetyWarnings,
	}, nil
}

// resolveTargetVersion selects the version to request from APT.
// Under the default minimum-change policy, it picks the lowest installable (non-negative priority,
// non-phased) version strictly greater than the installed binary version that satisfies >= minFixedVer
// (projected into the binary's epoch when binary epoch differs from source epoch, e.g. bsdutils).
func resolveTargetVersion(pkg model.InstalledPkg, minFixed version.Version, hasMinFixed bool, useLatest bool) string {
	if useLatest {
		return pkg.CandidateVersion
	}

	if hasMinFixed && len(pkg.AvailableVersions) > 0 {
		binMinFixed := eval.BinaryFixedVersion(pkg, minFixed)
		installedBin, hasInstalledBin := parseOptionalVersion(pkg.Version)

		var bestVer version.Version
		var bestRaw string
		found := false

		for _, av := range pkg.AvailableVersions {
			if av.Priority < 0 {
				continue
			}
			if av.PhasedPercent > 0 && av.PhasedPercent < 100 {
				continue
			}
			v, err := version.Parse(av.Version)
			if err != nil {
				continue
			}
			if hasInstalledBin && version.Compare(v, installedBin) <= 0 {
				continue
			}
			if version.Compare(v, binMinFixed) < 0 {
				continue
			}
			if !found || version.Compare(v, bestVer) < 0 {
				bestVer = v
				bestRaw = av.Version
				found = true
			}
		}
		if found {
			return bestRaw
		}
	}

	if pkg.CandidateVersion != "" {
		return pkg.CandidateVersion
	}
	return ""
}

func parseOptionalVersion(raw string) (version.Version, bool) {
	if strings.TrimSpace(raw) == "" {
		return version.Version{}, false
	}
	v, err := version.Parse(raw)
	if err != nil {
		return version.Version{}, false
	}
	return v, true
}

func formatTargetSpec(pkg model.InstalledPkg, targetVer string) string {
	name := pkg.Name
	if pkg.Arch != "" && pkg.Arch != "all" {
		name = pkg.Name + ":" + pkg.Arch
	}
	if targetVer != "" {
		return name + "=" + targetVer
	}
	return pkg.Name
}

func packageKey(pkg model.InstalledPkg) string {
	if pkg.Arch != "" && pkg.Arch != "all" {
		return pkg.Name + ":" + pkg.Arch
	}
	return pkg.Name
}

func matchDirectTarget(simName string, byFull, byBase map[string]*targetAccumulator) *targetAccumulator {
	if acc, ok := byFull[simName]; ok {
		return acc
	}
	base := stripArchSuffix(simName)
	if acc, ok := byBase[base]; ok {
		return acc
	}
	return nil
}

func stripArchSuffix(name string) string {
	if idx := strings.IndexByte(name, ':'); idx > 0 {
		return name[:idx]
	}
	return name
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// BoundTargets builds the exact pinned APT target specifications binding every reviewed
// direct and transitive package operation (upgrades, required dependency installs, and
// explicitly authorized removals) to its reviewed architecture and version.
func BoundTargets(p model.UpgradePlan) (specs []string, hasNewInstalls bool, autoMarkPkgs []string) {
	if len(p.Changes) == 0 {
		return append([]string(nil), p.DirectTargets...), false, nil
	}

	specSet := make(map[string]bool, len(p.Changes))
	autoSet := make(map[string]bool)

	for _, ch := range p.Changes {
		switch ch.Action {
		case "upgrade", "install":
			spec := formatChangeSpec(ch)
			if spec != "" {
				specSet[spec] = true
			}
			if ch.Action == "install" {
				hasNewInstalls = true
				if ch.Transitive {
					autoSet[formatChangeName(ch)] = true
				}
			}
		case "remove":
			if ch.Name != "" {
				specSet[formatChangeName(ch)+"-"] = true
			}
		}
	}

	return sortedKeys(specSet), hasNewInstalls, sortedKeys(autoSet)
}

func formatChangeName(ch model.PackageChange) string {
	name := ch.Name
	if ch.Arch != "" && ch.Arch != "all" && !strings.Contains(name, ":") {
		return name + ":" + ch.Arch
	}
	return name
}

func formatChangeSpec(ch model.PackageChange) string {
	name := formatChangeName(ch)
	if ch.ToVer != "" {
		return name + "=" + ch.ToVer
	}
	return name
}

// DiffChanges compares a reviewed set of simulated PackageChanges against a freshly
// re-simulated set and returns human-readable drift descriptions for any difference in
// package name, architecture, action, from_version, or to_version.
func DiffChanges(reviewed, fresh []model.PackageChange) []string {
	type changeKey struct {
		name   string
		action string
	}

	normKey := func(ch model.PackageChange) changeKey {
		return changeKey{
			name:   stripArchSuffix(ch.Name),
			action: ch.Action,
		}
	}

	revMap := make(map[changeKey]model.PackageChange, len(reviewed))
	for _, ch := range reviewed {
		revMap[normKey(ch)] = ch
	}
	freshMap := make(map[changeKey]model.PackageChange, len(fresh))
	for _, ch := range fresh {
		freshMap[normKey(ch)] = ch
	}

	var drifts []string
	for k, r := range revMap {
		f, ok := freshMap[k]
		if !ok {
			drifts = append(drifts, fmt.Sprintf("missing planned change %s (%s %s -> %s)", r.Name, r.Action, r.FromVer, r.ToVer))
			continue
		}
		if r.ToVer != f.ToVer || r.FromVer != f.FromVer || !archCompatible(r.Arch, f.Arch) {
			drifts = append(drifts, fmt.Sprintf("package %s drifted: reviewed %s [%s] %s -> %s, current solver resolves %s [%s] %s -> %s",
				r.Name, r.Action, r.Arch, r.FromVer, r.ToVer, f.Action, f.Arch, f.FromVer, f.ToVer))
		}
	}
	for k, f := range freshMap {
		if _, ok := revMap[k]; !ok {
			drifts = append(drifts, fmt.Sprintf("unexpected new change %s (%s [%s] %s -> %s)", f.Name, f.Action, f.Arch, f.FromVer, f.ToVer))
		}
	}
	sort.Strings(drifts)
	return drifts
}

func archCompatible(a, b string) bool {
	if a == "" || b == "" {
		return true
	}
	return a == b
}

// VerifyApplied checks that actual post-apply dpkg inventory matches every reviewed change
// in plan.Changes and that none of the targeted advisories remain fixable on the host.
func VerifyApplied(p model.UpgradePlan, postPkgs []model.InstalledPkg, postFindings []model.Finding) []string {
	byFull := make(map[string]model.InstalledPkg, len(postPkgs))
	byBase := make(map[string]model.InstalledPkg, len(postPkgs))
	for _, pkg := range postPkgs {
		byFull[packageKey(pkg)] = pkg
		if _, exists := byBase[pkg.Name]; !exists {
			byBase[pkg.Name] = pkg
		}
	}

	var issues []string
	for _, ch := range p.Changes {
		base := stripArchSuffix(ch.Name)
		full := formatChangeName(ch)
		installed, ok := byFull[full]
		if !ok {
			installed, ok = byBase[base]
		}

		switch ch.Action {
		case "upgrade", "install":
			if !ok {
				issues = append(issues, fmt.Sprintf("expected %s=%s to be installed after apply, but package is absent", ch.Name, ch.ToVer))
			} else if ch.ToVer != "" && installed.Version != ch.ToVer {
				issues = append(issues, fmt.Sprintf("expected %s=%s after apply, but dpkg reports %s", ch.Name, ch.ToVer, installed.Version))
			}
		case "remove":
			if ok {
				issues = append(issues, fmt.Sprintf("expected %s to be removed after apply, but dpkg still reports %s", ch.Name, installed.Version))
			}
		}
	}

	resolvedSet := make(map[string]bool, len(p.ResolvedIDs))
	for _, id := range p.ResolvedIDs {
		resolvedSet[strings.ToUpper(id)] = true
	}
	for _, f := range postFindings {
		if f.State == model.StateFixable && resolvedSet[strings.ToUpper(f.Advisory.ID)] {
			issues = append(issues, fmt.Sprintf("targeted advisory %s is still fixable after apply", f.Advisory.ID))
		}
	}

	sort.Strings(issues)
	return issues
}
