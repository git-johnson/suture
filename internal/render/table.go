package render

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
	"github.com/git-johnson/suture/internal/model"
)

// TableRenderer renders human-friendly terminal output using lipgloss styles.
type TableRenderer struct {
	w        io.Writer
	renderer *lipgloss.Renderer
	color    bool
}

// NewTableRenderer constructs a TableRenderer that disables ANSI colors when
// noColor is true, NO_COLOR is set, or w is not a TTY.
func NewTableRenderer(w io.Writer, noColor bool) *TableRenderer {
	useColor := !noColor && os.Getenv("NO_COLOR") == "" && isTTY(w)
	r := lipgloss.NewRenderer(w)
	if !useColor {
		r.SetColorProfile(termenv.Ascii)
	}
	return &TableRenderer{
		w:        w,
		renderer: r,
		color:    useColor,
	}
}

func isTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func (tr *TableRenderer) headerStyle() lipgloss.Style {
	return tr.renderer.NewStyle().Bold(true)
}

func (tr *TableRenderer) dimStyle() lipgloss.Style {
	return tr.renderer.NewStyle().Foreground(lipgloss.Color("242"))
}

func (tr *TableRenderer) severityBadge(sev model.Severity) string {
	label := strings.ToUpper(string(sev))
	if label == "" {
		label = "UNKNOWN"
	}
	st := tr.renderer.NewStyle().Bold(true)
	switch sev {
	case model.SeverityCritical:
		return st.Foreground(lipgloss.Color("196")).Render(label)
	case model.SeverityHigh:
		return st.Foreground(lipgloss.Color("203")).Render(label)
	case model.SeverityMedium:
		return st.Foreground(lipgloss.Color("214")).Render(label)
	case model.SeverityLow:
		return st.Foreground(lipgloss.Color("39")).Render(label)
	case model.SeverityNegligible:
		return tr.dimStyle().Render(label)
	default:
		return tr.dimStyle().Render(label)
	}
}

func (tr *TableRenderer) stateBadge(state model.FindingState, reason model.BlockReason) string {
	text := string(state)
	if state == model.StateBlocked && reason != "" {
		text = fmt.Sprintf("%s (%s)", state, reason)
	}
	switch state {
	case model.StateFixable:
		return tr.renderer.NewStyle().Bold(true).Foreground(lipgloss.Color("42")).Render(text)
	case model.StateBlocked:
		return tr.renderer.NewStyle().Foreground(lipgloss.Color("214")).Render(text)
	case model.StateUnfixed:
		return tr.renderer.NewStyle().Foreground(lipgloss.Color("203")).Render(text)
	case model.StateUntracked:
		return tr.dimStyle().Render(text)
	default:
		return text
	}
}

// RenderSync prints a concise summary of a `suture sync` run.
func (tr *TableRenderer) RenderSync(report model.SyncReport) {
	fmt.Fprintf(tr.w, "%s\n", tr.headerStyle().Render("Sync Complete"))
	fmt.Fprintf(tr.w, "  Host:        %s (%s %s, %s, %s)\n", report.Host.DistroID, report.Host.BaseDistro, report.Host.Codename, report.Host.Arch, report.Host.Tier)
	if report.AptUpdated {
		fmt.Fprintf(tr.w, "  APT cache:   updated\n")
	} else {
		fmt.Fprintf(tr.w, "  APT cache:   skipped (--no-apt-update)\n")
	}
	status := "downloaded"
	if report.Feed.NotModified {
		status = "up to date (304 Not Modified)"
	}
	fmt.Fprintf(tr.w, "  Feed:        %s (%d advisories for %s)\n", status, report.Feed.RecordCount, report.Feed.Release)
	fmt.Fprintf(tr.w, "  Updated at:  %s\n", report.Feed.UpdatedAt.UTC().Format(time.RFC3339))
}

// RenderStatus prints the host security posture summary for `suture status`.
func (tr *TableRenderer) RenderStatus(report model.StatusReport) {
	fmt.Fprintf(tr.w, "%s\n", tr.headerStyle().Render("Host Security Posture"))
	fmt.Fprintf(tr.w, "  Distro:      %s (base: %s %s, arch: %s, %s)\n",
		report.Host.DistroID, report.Host.BaseDistro, report.Host.Codename, report.Host.Arch, report.Host.Tier)
	if report.Host.BaseDistro == "ubuntu" {
		esm := "not attached"
		if report.Host.ProESMAttached {
			esm = "attached"
		}
		fmt.Fprintf(tr.w, "  Ubuntu ESM:  %s\n", esm)
	}
	freshness := "fresh"
	if report.FeedStale {
		freshness = "STALE"
	}
	fmt.Fprintf(tr.w, "  Feed cache:  %s (%s, %d records)\n",
		report.Feed.UpdatedAt.UTC().Format(time.RFC3339), freshness, report.Feed.RecordCount)
	fmt.Fprintf(tr.w, "  Installed:   %d packages\n\n", report.Counts.TotalInstalled)

	rows := [][]string{
		{"Fixable", fmt.Sprintf("%d", report.Counts.Fixable), "Security updates ready to install"},
		{"Blocked", fmt.Sprintf("%d", report.Counts.Blocked), formatBlockedBreakdown(report.Counts.BlockedByReason)},
		{"Unfixed", fmt.Sprintf("%d", report.Counts.Unfixed), "No upstream fix available yet"},
		{"Untracked", fmt.Sprintf("%d", report.Counts.Untracked), "Third-party or derivative packages"},
	}
	tr.renderSimpleTable([]string{"STATE", "COUNT", "DETAILS"}, rows)

	if report.RebootRequired {
		fmt.Fprintf(tr.w, "\n%s\n", tr.renderer.NewStyle().Bold(true).Foreground(lipgloss.Color("214")).Render("Reboot required (/var/run/reboot-required is present)"))
	}
}

func formatBlockedBreakdown(byReason map[string]int) string {
	if len(byReason) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(byReason))
	for k := range byReason {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, byReason[k]))
	}
	return strings.Join(parts, ", ")
}

// RenderList prints the advisory findings table for `suture list`.
func (tr *TableRenderer) RenderList(report model.ListReport) {
	if len(report.Findings) == 0 {
		fmt.Fprintf(tr.w, "No matching findings for %s (%s).\n", report.Host.DistroID, report.Host.Codename)
		return
	}

	headers := []string{"ADVISORY", "SEVERITY", "PACKAGE", "INSTALLED", "FIXED", "STATE"}
	rows := make([][]string, 0, len(report.Findings))

	for _, f := range report.Findings {
		pkgLabel := formatAffectedPackages(f)
		installedVer := "-"
		if len(f.AffectedPkgs) > 0 {
			installedVer = f.AffectedPkgs[0].Version
		}
		fixedVer := f.Advisory.FixedVersion
		if fixedVer == "" {
			if f.State == model.StateUntracked && len(f.AffectedPkgs) > 0 {
				fixedVer = f.AffectedPkgs[0].CandidateOrigin
			} else {
				fixedVer = "-"
			}
		}
		rows = append(rows, []string{
			f.Advisory.ID,
			tr.severityBadge(f.Advisory.Severity),
			pkgLabel,
			installedVer,
			fixedVer,
			tr.stateBadge(f.State, f.BlockReason),
		})
	}

	tr.renderSimpleTable(headers, rows)
}

// RenderInfo prints detailed information about a single CVE, DSA, or USN for `suture info`.
func (tr *TableRenderer) RenderInfo(report model.InfoReport) {
	fmt.Fprintf(tr.w, "%s %s\n", tr.headerStyle().Render("Advisory Lookup:"), report.Query)
	fmt.Fprintf(tr.w, "  Host: %s (%s %s, %s)\n\n", report.Host.DistroID, report.Host.BaseDistro, report.Host.Codename, report.Host.Arch)

	if len(report.Findings) == 0 && len(report.NotAffected) == 0 {
		fmt.Fprintf(tr.w, "No records found matching %q for release %s.\n", report.Query, report.Host.Codename)
		return
	}

	for _, f := range report.Findings {
		adv := f.Advisory
		fmt.Fprintf(tr.w, "%s  %s  %s\n",
			tr.headerStyle().Render(adv.ID),
			tr.severityBadge(adv.Severity),
			tr.stateBadge(f.State, f.BlockReason))
		if len(adv.Aliases) > 0 {
			fmt.Fprintf(tr.w, "  Aliases:       %s\n", strings.Join(adv.Aliases, ", "))
		}
		fmt.Fprintf(tr.w, "  Source Pkg:    %s\n", adv.SourcePkg)
		fmt.Fprintf(tr.w, "  Triage Status: %s\n", adv.TriageStatus)
		if adv.FixedVersion != "" {
			fmt.Fprintf(tr.w, "  Fixed Version: %s\n", adv.FixedVersion)
		} else {
			fmt.Fprintf(tr.w, "  Fixed Version: (none)\n")
		}
		if adv.Pocket != "" {
			fmt.Fprintf(tr.w, "  Pocket:        %s\n", adv.Pocket)
		}
		if adv.RequiresPro {
			fmt.Fprintf(tr.w, "  Ubuntu Pro:    required\n")
		}
		if adv.Description != "" {
			fmt.Fprintf(tr.w, "  Description:   %s\n", adv.Description)
		}
		if len(f.AffectedPkgs) > 0 {
			fmt.Fprintf(tr.w, "  Affected Installed Packages:\n")
			for _, pkg := range f.AffectedPkgs {
				extra := ""
				if pkg.IsHeld {
					extra += " [held]"
				}
				if pkg.PhasedPercent > 0 {
					extra += fmt.Sprintf(" [phased %d%%]", pkg.PhasedPercent)
				}
				if pkg.CandidateVersion != "" {
					fmt.Fprintf(tr.w, "    - %s (%s -> candidate %s)%s\n", pkg.Name, pkg.Version, pkg.CandidateVersion, extra)
				} else {
					fmt.Fprintf(tr.w, "    - %s (%s)%s\n", pkg.Name, pkg.Version, extra)
				}
			}
		}
		if len(adv.References) > 0 {
			fmt.Fprintf(tr.w, "  References:\n")
			for _, ref := range adv.References {
				fmt.Fprintf(tr.w, "    - %s\n", ref)
			}
		}
		fmt.Fprintln(tr.w)
	}

	if len(report.NotAffected) > 0 {
		fmt.Fprintf(tr.w, "%s\n", tr.headerStyle().Render("Non-Affected / Not Installed Entries:"))
		for _, adv := range report.NotAffected {
			fmt.Fprintf(tr.w, "  - %s (source: %s, status: %s, severity: %s", adv.ID, adv.SourcePkg, adv.TriageStatus, adv.Severity)
			if adv.FixedVersion != "" {
				fmt.Fprintf(tr.w, ", fixed: %s", adv.FixedVersion)
			}
			fmt.Fprintln(tr.w, ")")
		}
	}
}

// RenderUpgradePlan prints the blast-radius preview for `suture upgrade`.
func (tr *TableRenderer) RenderUpgradePlan(plan model.UpgradePlan) {
	fmt.Fprintf(tr.w, "%s\n", tr.headerStyle().Render("Security Upgrade Plan"))
	fmt.Fprintf(tr.w, "  Host:          %s (%s %s, %s)\n", plan.Host.DistroID, plan.Host.BaseDistro, plan.Host.Codename, plan.Host.Arch)
	if plan.VersionPolicy != "" {
		fmt.Fprintf(tr.w, "  Version Policy: %s\n", plan.VersionPolicy)
	}
	fmt.Fprintf(tr.w, "  Direct Targets: %d\n", len(plan.DirectTargets))
	fmt.Fprintf(tr.w, "  Total Changes:  %d\n", len(plan.Changes))
	fmt.Fprintf(tr.w, "  Advisories:     %d\n\n", len(plan.ResolvedIDs))

	if len(plan.SafetyWarnings) > 0 {
		fmt.Fprintf(tr.w, "%s\n", tr.renderer.NewStyle().Bold(true).Foreground(lipgloss.Color("203")).Render("Safety Warnings"))
		for _, w := range plan.SafetyWarnings {
			fmt.Fprintf(tr.w, "  ! %s\n", w)
		}
		fmt.Fprintln(tr.w)
	}

	var directRows, transitiveRows [][]string
	for _, ch := range plan.Changes {
		row := []string{
			ch.Name,
			ch.Action,
			nonEmptyOrDash(ch.FromVer),
			nonEmptyOrDash(ch.ToVer),
			strings.Join(ch.Resolves, ", "),
		}
		if ch.Transitive {
			transitiveRows = append(transitiveRows, row[:4])
		} else {
			directRows = append(directRows, row)
		}
	}

	if len(directRows) > 0 {
		fmt.Fprintf(tr.w, "%s\n", tr.headerStyle().Render("Direct Security Targets"))
		tr.renderSimpleTable([]string{"PACKAGE", "ACTION", "FROM", "TO", "RESOLVES"}, directRows)
		fmt.Fprintln(tr.w)
	}

	if len(transitiveRows) > 0 {
		fmt.Fprintf(tr.w, "%s\n", tr.headerStyle().Render("Transitive Dependencies"))
		tr.renderSimpleTable([]string{"PACKAGE", "ACTION", "FROM", "TO"}, transitiveRows)
		fmt.Fprintln(tr.w)
	}

	if len(plan.SkippedBlocked) > 0 {
		fmt.Fprintf(tr.w, "%s\n", tr.headerStyle().Render("Skipped / Blocked Advisories"))
		skippedRows := make([][]string, 0, len(plan.SkippedBlocked))
		for _, f := range plan.SkippedBlocked {
			skippedRows = append(skippedRows, []string{
				f.Advisory.ID,
				tr.severityBadge(f.Advisory.Severity),
				formatAffectedPackages(f),
				tr.stateBadge(f.State, f.BlockReason),
			})
		}
		tr.renderSimpleTable([]string{"ADVISORY", "SEVERITY", "PACKAGE", "STATE"}, skippedRows)
		fmt.Fprintln(tr.w)
	}
}

// RenderUpgradeAudit prints the post-patch audit summary.
func (tr *TableRenderer) RenderUpgradeAudit(res model.UpgradeResult) {
	if res.DryRun {
		tr.RenderUpgradePlan(res.Plan)
		fmt.Fprintln(tr.w, "Dry run complete; no changes were made.")
		return
	}

	fmt.Fprintf(tr.w, "\n%s\n", tr.headerStyle().Render("Post-Patch Audit"))
	if !res.Applied {
		fmt.Fprintln(tr.w, "  No security upgrades were applied.")
	} else {
		fmt.Fprintf(tr.w, "  Upgraded targets: %d\n", len(res.Plan.DirectTargets))
		fmt.Fprintf(tr.w, "  Resolved IDs:     %d\n", len(res.Plan.ResolvedIDs))
	}
	if res.RebootRequired {
		fmt.Fprintf(tr.w, "  Reboot required:  YES (/var/run/reboot-required)\n")
		if len(res.RebootPkgs) > 0 {
			fmt.Fprintf(tr.w, "  Reboot packages:  %s\n", strings.Join(res.RebootPkgs, ", "))
		}
	} else {
		fmt.Fprintf(tr.w, "  Reboot required:  no\n")
	}
}

func formatAffectedPackages(f model.Finding) string {
	if len(f.AffectedPkgs) == 0 {
		return f.Advisory.SourcePkg
	}
	names := make([]string, 0, len(f.AffectedPkgs))
	for _, p := range f.AffectedPkgs {
		names = append(names, p.Name)
	}
	if len(names) == 1 && names[0] == f.Advisory.SourcePkg {
		return names[0]
	}
	return fmt.Sprintf("%s (%s)", f.Advisory.SourcePkg, strings.Join(names, ", "))
}

func nonEmptyOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (tr *TableRenderer) renderSimpleTable(headers []string, rows [][]string) {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = lipgloss.Width(h)
	}
	for _, r := range rows {
		for i := 0; i < len(r) && i < len(widths); i++ {
			if w := lipgloss.Width(r[i]); w > widths[i] {
				widths[i] = w
			}
		}
	}

	printRow := func(cols []string, bold bool) {
		var b strings.Builder
		for i, col := range cols {
			if i > 0 {
				b.WriteString("  ")
			}
			rendered := col
			if bold {
				rendered = tr.headerStyle().Render(col)
			}
			b.WriteString(rendered)
			if i < len(cols)-1 {
				pad := widths[i] - lipgloss.Width(col)
				if pad > 0 {
					b.WriteString(strings.Repeat(" ", pad))
				}
			}
		}
		fmt.Fprintln(tr.w, b.String())
	}

	printRow(headers, true)
	sep := make([]string, len(headers))
	for i, w := range widths {
		sep[i] = strings.Repeat("-", w)
	}
	printRow(sep, false)
	for _, r := range rows {
		printRow(r, false)
	}
}
