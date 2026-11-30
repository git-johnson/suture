package render

import (
	"encoding/json"
	"io"

	"github.com/git-johnson/suture/internal/model"
)

// WriteJSON encodes v as deterministic indented JSON to w.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// WriteStatusJSON writes a StatusReport as JSON.
func WriteStatusJSON(w io.Writer, report model.StatusReport) error {
	return WriteJSON(w, report)
}

// WriteListJSON writes a ListReport as JSON, ensuring Findings is never null.
func WriteListJSON(w io.Writer, report model.ListReport) error {
	if report.Findings == nil {
		report.Findings = []model.Finding{}
	}
	return WriteJSON(w, report)
}

// WriteSyncJSON writes a SyncReport as JSON.
func WriteSyncJSON(w io.Writer, report model.SyncReport) error {
	return WriteJSON(w, report)
}

// WriteInfoJSON writes an InfoReport as JSON, ensuring Findings is never null.
func WriteInfoJSON(w io.Writer, report model.InfoReport) error {
	if report.Findings == nil {
		report.Findings = []model.Finding{}
	}
	return WriteJSON(w, report)
}

// WriteUpgradeJSON writes an UpgradeResult as JSON, ensuring slice fields are never null.
func WriteUpgradeJSON(w io.Writer, res model.UpgradeResult) error {
	if res.Plan.DirectTargets == nil {
		res.Plan.DirectTargets = []string{}
	}
	if res.Plan.Changes == nil {
		res.Plan.Changes = []model.PackageChange{}
	}
	if res.Plan.ResolvedIDs == nil {
		res.Plan.ResolvedIDs = []string{}
	}
	return WriteJSON(w, res)
}
