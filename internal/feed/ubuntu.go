package feed

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/git-johnson/suture/internal/model"
	"github.com/ulikunitz/xz"
)

const (
	DefaultUbuntuOSVURL = "https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/all.zip"
	ubuntuCacheVersion  = 2
)

var (
	// Matches bare ISO-8601 date strings (e.g. "2024-08-16") occasionally emitted as OSV fixed
	// versions when Canonical's tracker records a deferral date rather than a package version.
	isoDateOnlyRe = regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$`)
)

// ubuntuCodenameToVersion maps Ubuntu release codenames to their numeric release version.
var ubuntuCodenameToVersion = map[string]string{
	"trusty":   "14.04",
	"xenial":   "16.04",
	"bionic":   "18.04",
	"focal":    "20.04",
	"jammy":    "22.04",
	"lunar":    "23.04",
	"mantic":   "23.10",
	"noble":    "24.04",
	"oracular": "24.10",
	"plucky":   "25.04",
	"questing": "25.10",
	"resolute": "26.04",
}

// UbuntuProvider fetches and parses Canonical's Ubuntu OSV security metadata.
type UbuntuProvider struct {
	SourceURL string
	Cache     *Cache
	Client    *http.Client
}

type osvRecord struct {
	SchemaVersion string           `json:"schema_version"`
	ID            string           `json:"id"`
	Summary       string           `json:"summary"`
	Details       string           `json:"details"`
	Withdrawn     string           `json:"withdrawn,omitempty"`
	Aliases       []string         `json:"aliases"`
	Upstream      []string         `json:"upstream"`
	Related       []string         `json:"related"`
	Severity      []osvSeverity    `json:"severity"`
	Affected      []osvAffected    `json:"affected"`
	References    []osvReference   `json:"references"`
	DatabaseSpec  *osvDatabaseSpec `json:"database_specific,omitempty"`
}

type osvSeverity struct {
	Type   string `json:"type"`
	Score  string `json:"score"`
	Source string `json:"source,omitempty"`
}

type osvDatabaseSpec struct {
	UbuntuPriority string `json:"ubuntu_priority"`
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type osvAffected struct {
	Package       osvPackage               `json:"package"`
	Ranges        []osvRange               `json:"ranges"`
	Severity      []osvSeverity            `json:"severity,omitempty"`
	EcosystemSpec *osvEcosystemSpec        `json:"ecosystem_specific,omitempty"`
	DatabaseSpec  *osvAffectedDatabaseSpec `json:"database_specific,omitempty"`
}

type osvAffectedDatabaseSpec struct {
	CVEsMap *osvCVEsMap `json:"cves_map,omitempty"`
}

type osvCVEsMap struct {
	Ecosystem string           `json:"ecosystem"`
	CVEs      []osvCVESeverity `json:"cves"`
}

type osvCVESeverity struct {
	ID       string        `json:"id"`
	Severity []osvSeverity `json:"severity"`
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	PURL      string `json:"purl"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

type osvEcosystemSpec struct {
	UbuntuPriority string `json:"ubuntu_priority"`
	Availability   string `json:"availability"`
	Status         string `json:"status"`
}

// ubuntuDiskCache stores normalized Ubuntu advisories in a deduplicated, source-indexed,
// gzip-compressed layout so shared CVE metadata (descriptions, references, aliases) is stored
// once across all kernel flavors and status/list/upgrade only hydrate installed source packages.
type ubuntuDiskCache struct {
	Version  int                         `json:"v"`
	Release  string                      `json:"r"`
	Metadata map[string]ubuntuCVEMeta    `json:"m"`
	BySource map[string][]ubuntuPkgEntry `json:"p"`
}

type ubuntuCVEMeta struct {
	Aliases     []string `json:"a,omitempty"`
	Description string   `json:"d,omitempty"`
	References  []string `json:"u,omitempty"`
}

type ubuntuPkgEntry struct {
	ID           string         `json:"i"`
	FixedVersion string         `json:"f,omitempty"`
	Severity     model.Severity `json:"s"`
	TriageStatus string         `json:"t"`
	RequiresPro  bool           `json:"p,omitempty"`
	Pocket       string         `json:"k,omitempty"`
}

func (p *UbuntuProvider) sourceURL() string {
	if p.SourceURL != "" {
		return p.SourceURL
	}
	return DefaultUbuntuOSVURL
}

func ubuntuCacheFile(codename string) string {
	return fmt.Sprintf("ubuntu-%s.cache.gz", strings.ToLower(strings.TrimSpace(codename)))
}

func ubuntuLegacyCacheFile(codename string) string {
	return fmt.Sprintf("ubuntu-%s.json", strings.ToLower(strings.TrimSpace(codename)))
}

// Sync streams Canonical's Ubuntu OSV archive (zip, tar.xz, tar.gz, or JSON) to disk,
// filters and normalizes advisories for host.Codename, and writes a compact deduplicated cache.
func (p *UbuntuProvider) Sync(ctx context.Context, host model.HostInfo, opts SyncOptions) (model.FeedMetadata, error) {
	writeDir, err := p.Cache.ResolveWriteDir()
	if err != nil {
		return model.FeedMetadata{}, err
	}

	var prevMeta model.FeedMetadata
	if existing, _, err := p.Cache.ReadMetadata(); err == nil &&
		existing.BaseDistro == "ubuntu" &&
		existing.Release == host.Codename &&
		existing.SourceURL == p.sourceURL() {
		prevMeta = existing
	}

	res, err := FetchConditionalToFile(ctx, p.Client, p.sourceURL(), prevMeta.ETag, prevMeta.LastModified, opts.Force, writeDir)
	if err != nil {
		return model.FeedMetadata{}, fmt.Errorf("sync ubuntu feed: %w", err)
	}
	if res.FilePath != "" {
		defer os.Remove(res.FilePath)
	}

	cacheFile := ubuntuCacheFile(host.Codename)
	now := time.Now().UTC()

	if res.NotModified {
		if dc, readErr := p.readDiskCache(host.Codename); readErr == nil {
			meta := model.FeedMetadata{
				BaseDistro:   "ubuntu",
				Release:      host.Codename,
				SourceURL:    p.sourceURL(),
				UpdatedAt:    now,
				ETag:         res.ETag,
				LastModified: res.LastModified,
				NotModified:  true,
				RecordCount:  countDiskCacheActionable(dc),
			}
			if err := p.Cache.WriteMetadata(writeDir, meta); err != nil {
				return model.FeedMetadata{}, err
			}
			return meta, nil
		}
		res, err = FetchConditionalToFile(ctx, p.Client, p.sourceURL(), "", "", true, writeDir)
		if err != nil {
			return model.FeedMetadata{}, fmt.Errorf("sync ubuntu feed (forced fallback): %w", err)
		}
		if res.FilePath != "" {
			defer os.Remove(res.FilePath)
		}
	}

	advisories, err := ParseUbuntuOSVFile(res.FilePath, host.Codename)
	if err != nil {
		return model.FeedMetadata{}, fmt.Errorf("parse ubuntu osv feed: %w", err)
	}

	dc := buildDiskCache(strings.ToLower(strings.TrimSpace(host.Codename)), advisories)
	compressed, err := encodeDiskCache(dc)
	if err != nil {
		return model.FeedMetadata{}, fmt.Errorf("encode ubuntu cache: %w", err)
	}
	if err := p.Cache.WritePayload(writeDir, cacheFile, compressed); err != nil {
		return model.FeedMetadata{}, fmt.Errorf("write ubuntu cache: %w", err)
	}

	meta := model.FeedMetadata{
		BaseDistro:   "ubuntu",
		Release:      host.Codename,
		SourceURL:    p.sourceURL(),
		UpdatedAt:    now,
		ETag:         res.ETag,
		LastModified: res.LastModified,
		NotModified:  false,
		RecordCount:  countActionable(advisories),
	}
	if err := p.Cache.WriteMetadata(writeDir, meta); err != nil {
		return model.FeedMetadata{}, fmt.Errorf("write ubuntu metadata: %w", err)
	}
	return meta, nil
}

// Load returns all actionable advisories for host.Codename from the local Ubuntu cache.
func (p *UbuntuProvider) Load(ctx context.Context, host model.HostInfo) ([]model.Advisory, model.FeedMetadata, error) {
	return p.loadFiltered(host, nil, false)
}

// LoadForSources materializes actionable advisories only for source packages present in sources.
func (p *UbuntuProvider) LoadForSources(ctx context.Context, host model.HostInfo, sources map[string]bool) ([]model.Advisory, model.FeedMetadata, error) {
	return p.loadFiltered(host, sources, false)
}

// LoadAll returns all cached advisories (including not-affected and withdrawn) for `suture info`.
func (p *UbuntuProvider) LoadAll(ctx context.Context, host model.HostInfo) ([]model.Advisory, model.FeedMetadata, error) {
	return p.loadFiltered(host, nil, true)
}

func (p *UbuntuProvider) loadFiltered(host model.HostInfo, sources map[string]bool, includeNonActionable bool) ([]model.Advisory, model.FeedMetadata, error) {
	meta, _, err := p.Cache.ReadMetadata()
	if err != nil {
		return nil, model.FeedMetadata{}, err
	}

	dc, err := p.readDiskCache(host.Codename)
	if err == nil {
		return hydrateDiskCache(dc, sources, includeNonActionable), meta, nil
	}

	// Backwards-compatible fallback for older uncompressed ubuntu-<codename>.json cache files.
	legacyData, legacyErr := p.Cache.ReadPayload(ubuntuLegacyCacheFile(host.Codename))
	if legacyErr != nil {
		return nil, model.FeedMetadata{}, err
	}
	var all []model.Advisory
	if err := json.Unmarshal(legacyData, &all); err != nil {
		return nil, model.FeedMetadata{}, fmt.Errorf("parse legacy ubuntu cache: %w", err)
	}
	out := make([]model.Advisory, 0, len(all))
	for _, a := range all {
		if !includeNonActionable && (a.TriageStatus == "not-affected" || a.TriageStatus == "undetermined") {
			continue
		}
		if sources != nil && !sources[a.SourcePkg] {
			continue
		}
		out = append(out, a)
	}
	return out, meta, nil
}

func (p *UbuntuProvider) readDiskCache(codename string) (*ubuntuDiskCache, error) {
	compressed, err := p.Cache.ReadPayload(ubuntuCacheFile(codename))
	if err != nil {
		return nil, err
	}
	gr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("open ubuntu cache gzip: %w", err)
	}
	defer gr.Close()

	var dc ubuntuDiskCache
	if err := json.NewDecoder(gr).Decode(&dc); err != nil {
		return nil, fmt.Errorf("decode ubuntu cache: %w", err)
	}
	return &dc, nil
}

func buildDiskCache(codename string, advisories []model.Advisory) *ubuntuDiskCache {
	dc := &ubuntuDiskCache{
		Version:  ubuntuCacheVersion,
		Release:  codename,
		Metadata: make(map[string]ubuntuCVEMeta),
		BySource: make(map[string][]ubuntuPkgEntry),
	}

	for _, adv := range advisories {
		if existing, ok := dc.Metadata[adv.ID]; ok {
			// Merge any additional aliases or references if multiple entries share the same ID.
			if len(adv.Aliases) > len(existing.Aliases) {
				existing.Aliases = adv.Aliases
			}
			if existing.Description == "" && adv.Description != "" {
				existing.Description = adv.Description
			}
			if len(adv.References) > len(existing.References) {
				existing.References = adv.References
			}
			dc.Metadata[adv.ID] = existing
		} else {
			dc.Metadata[adv.ID] = ubuntuCVEMeta{
				Aliases:     adv.Aliases,
				Description: adv.Description,
				References:  adv.References,
			}
		}

		dc.BySource[adv.SourcePkg] = append(dc.BySource[adv.SourcePkg], ubuntuPkgEntry{
			ID:           adv.ID,
			FixedVersion: adv.FixedVersion,
			Severity:     adv.Severity,
			TriageStatus: adv.TriageStatus,
			RequiresPro:  adv.RequiresPro,
			Pocket:       adv.Pocket,
		})
	}
	return dc
}

func encodeDiskCache(dc *ubuntuDiskCache) ([]byte, error) {
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if err := json.NewEncoder(gw).Encode(dc); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func hydrateDiskCache(dc *ubuntuDiskCache, sources map[string]bool, includeNonActionable bool) []model.Advisory {
	var out []model.Advisory

	addSource := func(srcPkg string, entries []ubuntuPkgEntry) {
		for _, e := range entries {
			if !includeNonActionable && (e.TriageStatus == "not-affected" || e.TriageStatus == "undetermined") {
				continue
			}
			meta := dc.Metadata[e.ID]
			out = append(out, model.Advisory{
				ID:           e.ID,
				Aliases:      meta.Aliases,
				SourcePkg:    srcPkg,
				Release:      dc.Release,
				FixedVersion: e.FixedVersion,
				Severity:     e.Severity,
				TriageStatus: e.TriageStatus,
				RequiresPro:  e.RequiresPro,
				Pocket:       e.Pocket,
				Description:  meta.Description,
				References:   meta.References,
			})
		}
	}

	if sources != nil {
		for srcPkg := range sources {
			if entries, ok := dc.BySource[srcPkg]; ok {
				addSource(srcPkg, entries)
			}
		}
	} else {
		for srcPkg, entries := range dc.BySource {
			addSource(srcPkg, entries)
		}
	}

	sortAdvisories(out)
	return out
}

func countDiskCacheActionable(dc *ubuntuDiskCache) int {
	n := 0
	for _, entries := range dc.BySource {
		for _, e := range entries {
			if e.TriageStatus == "not-affected" || e.TriageStatus == "undetermined" {
				continue
			}
			n++
		}
	}
	return n
}

// UbuntuReleaseVersion resolves an Ubuntu codename (e.g. "noble") to its release version (e.g. "24.04").
func UbuntuReleaseVersion(codename string) (string, bool) {
	c := strings.ToLower(strings.TrimSpace(codename))
	if v, ok := ubuntuCodenameToVersion[c]; ok {
		return v, true
	}
	if strings.Count(c, ".") == 1 && len(c) >= 4 {
		return c, true
	}
	return "", false
}

// ParseUbuntuOSVFile streams an on-disk Ubuntu OSV archive/JSON file and normalizes
// records matching codename without buffering the entire archive in RAM.
func ParseUbuntuOSVFile(path, codename string) ([]model.Advisory, error) {
	releaseVer, ok := UbuntuReleaseVersion(codename)
	if !ok {
		return nil, fmt.Errorf("unknown ubuntu release codename %q", codename)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open ubuntu osv file: %w", err)
	}
	defer f.Close()

	var magic [6]byte
	n, _ := io.ReadFull(f, magic[:])
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	releaseNeedle := []byte(releaseVer)
	var records []osvRecord

	switch {
	case n >= 4 && bytes.Equal(magic[:4], []byte{'P', 'K', 0x03, 0x04}):
		_ = f.Close()
		zr, err := zip.OpenReader(path)
		if err != nil {
			return nil, fmt.Errorf("open osv zip: %w", err)
		}
		defer zr.Close()
		records, err = readOSVFromZipReader(&zr.Reader, releaseNeedle)
		if err != nil {
			return nil, err
		}
	case n >= 6 && bytes.Equal(magic[:6], []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}):
		xr, err := xz.NewReader(bufio.NewReaderSize(f, 256*1024))
		if err != nil {
			return nil, fmt.Errorf("open osv xz: %w", err)
		}
		records, err = readOSVFromTar(xr, releaseNeedle)
		if err != nil {
			return nil, err
		}
	case n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		gr, err := gzip.NewReader(bufio.NewReaderSize(f, 256*1024))
		if err != nil {
			return nil, fmt.Errorf("open osv gzip: %w", err)
		}
		defer gr.Close()
		records, err = readOSVFromTar(gr, releaseNeedle)
		if err != nil {
			return nil, err
		}
	default:
		data, err := io.ReadAll(f)
		if err != nil {
			return nil, err
		}
		records, err = readOSVFromJSON(data)
		if err != nil {
			return nil, err
		}
	}

	return NormalizeUbuntuOSVRecords(records, strings.ToLower(strings.TrimSpace(codename)), releaseVer), nil
}

// ParseUbuntuOSVPayload auto-detects archive/JSON format from an in-memory byte slice
// and normalizes Ubuntu OSV records for codename.
func ParseUbuntuOSVPayload(data []byte, codename string) ([]model.Advisory, error) {
	releaseVer, ok := UbuntuReleaseVersion(codename)
	if !ok {
		return nil, fmt.Errorf("unknown ubuntu release codename %q", codename)
	}

	releaseNeedle := []byte(releaseVer)
	var records []osvRecord
	var err error

	switch {
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{'P', 'K', 0x03, 0x04}):
		zr, zErr := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if zErr != nil {
			return nil, fmt.Errorf("open osv zip: %w", zErr)
		}
		records, err = readOSVFromZipReader(zr, releaseNeedle)
	case len(data) >= 6 && bytes.Equal(data[:6], []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}):
		xr, xErr := xz.NewReader(bytes.NewReader(data))
		if xErr != nil {
			return nil, fmt.Errorf("open osv xz: %w", xErr)
		}
		records, err = readOSVFromTar(xr, releaseNeedle)
	case len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b:
		gr, gErr := gzip.NewReader(bytes.NewReader(data))
		if gErr != nil {
			return nil, fmt.Errorf("open osv gzip: %w", gErr)
		}
		defer gr.Close()
		records, err = readOSVFromTar(gr, releaseNeedle)
	default:
		records, err = readOSVFromJSON(data)
	}
	if err != nil {
		return nil, err
	}

	return NormalizeUbuntuOSVRecords(records, strings.ToLower(strings.TrimSpace(codename)), releaseVer), nil
}

func readOSVFromZipReader(zr *zip.Reader, releaseNeedle []byte) ([]osvRecord, error) {
	var records []osvRecord
	var buf bytes.Buffer

	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(f.Name), ".json") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		buf.Reset()
		_, readErr := io.Copy(&buf, rc)
		_ = rc.Close()
		if readErr != nil {
			continue
		}
		raw := buf.Bytes()
		if len(releaseNeedle) > 0 && !bytes.Contains(raw, releaseNeedle) {
			continue
		}
		var rec osvRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			continue
		}
		if rec.ID != "" {
			records = append(records, rec)
		}
	}
	return records, nil
}

func readOSVFromTar(r io.Reader, releaseNeedle []byte) ([]osvRecord, error) {
	tr := tar.NewReader(r)
	var records []osvRecord
	var buf bytes.Buffer

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read osv tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || !strings.HasSuffix(strings.ToLower(hdr.Name), ".json") {
			continue
		}
		buf.Reset()
		if _, err := io.Copy(&buf, tr); err != nil {
			return nil, fmt.Errorf("read osv tar entry %s: %w", hdr.Name, err)
		}
		raw := buf.Bytes()
		if len(releaseNeedle) > 0 && !bytes.Contains(raw, releaseNeedle) {
			continue
		}
		var rec osvRecord
		if decErr := json.Unmarshal(raw, &rec); decErr != nil {
			continue
		}
		if rec.ID != "" {
			records = append(records, rec)
		}
	}
	return records, nil
}

func readOSVFromJSON(data []byte) ([]osvRecord, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var list []osvRecord
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("decode osv json array: %w", err)
		}
		return list, nil
	}
	if trimmed[0] == '{' {
		var single osvRecord
		if err := json.Unmarshal(trimmed, &single); err == nil && single.ID != "" {
			return []osvRecord{single}, nil
		}
		var list []osvRecord
		scanner := bufio.NewScanner(bytes.NewReader(trimmed))
		scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			var rec osvRecord
			if err := json.Unmarshal(line, &rec); err != nil {
				return nil, fmt.Errorf("decode osv ndjson line: %w", err)
			}
			if rec.ID != "" {
				list = append(list, rec)
			}
		}
		return list, scanner.Err()
	}
	return nil, fmt.Errorf("unrecognized ubuntu OSV payload format")
}

// extractedAffected holds normalized advisory info for a single (source_pkg, track)
// plus per-CVE severities extracted from a USN's database_specific.cves_map.
type extractedAffected struct {
	advisory    model.Advisory
	track       string // "standard" (Ubuntu + ESM), "fips", "realtime", "ros", "anbox"
	cveSeverity map[string]model.Severity
	cveIDsInMap []string
	hasCVEsMap  bool
}

// NormalizeUbuntuOSVRecords converts raw OSV records into normalized model.Advisory entries
// for a single Ubuntu release.
//   - Keeps separate edition tracks (standard/ESM vs FIPS vs realtime vs ROS) so FIPS-only fixes
//     never overwrite or conflate with standard Noble fixes.
//   - Respects per-ecosystem `cves_map` on USN records so CVEs affecting other releases are not
//     wrongly attached to Noble.
//   - Keeps CVE identity strictly separate from USN membership (no sibling CVE aliasing).
//   - Marks withdrawn records (`withdrawn != ""`) as not-affected and rejects ISO-date anomalies.
func NormalizeUbuntuOSVRecords(records []osvRecord, codename, releaseVer string) []model.Advisory {
	type advKey struct {
		id     string
		srcPkg string
		track  string
	}

	cveIndex := make(map[advKey]*model.Advisory)
	var usnOnly []model.Advisory

	// Process CVE records first so USN records link cleanly into them.
	sortedRecs := make([]osvRecord, len(records))
	copy(sortedRecs, records)
	sort.SliceStable(sortedRecs, func(i, j int) bool {
		iUSN := strings.HasPrefix(strings.ToUpper(sortedRecs[i].ID), "USN-")
		jUSN := strings.HasPrefix(strings.ToUpper(sortedRecs[j].ID), "USN-")
		if iUSN != jUSN {
			return !iUSN
		}
		return sortedRecs[i].ID < sortedRecs[j].ID
	})

	for _, rec := range sortedRecs {
		perPkgTrack := extractAffectedForRelease(rec, codename, releaseVer)
		if len(perPkgTrack) == 0 {
			continue
		}

		isUSN := strings.HasPrefix(strings.ToUpper(strings.TrimSpace(rec.ID)), "USN-")

		if !isUSN {
			canonicalID, aliases := normalizeCVEIDs(rec.ID, rec.Aliases, rec.Upstream, rec.Related)
			for _, item := range perPkgTrack {
				adv := item.advisory
				adv.ID = canonicalID
				adv.Aliases = aliases
				k := advKey{id: strings.ToUpper(canonicalID), srcPkg: adv.SourcePkg, track: item.track}
				if existing, ok := cveIndex[k]; ok {
					mergeSameCVE(existing, adv)
				} else {
					copyAdv := adv
					cveIndex[k] = &copyAdv
				}
			}
			continue
		}

		// USN record: link USN ID onto each constituent CVE on the SAME (source_pkg, track).
		usnID := strings.TrimSpace(rec.ID)
		usnRefs := filterUSNNoticeRefs(usnID, rec.References)
		topLevelCVEs := extractReferencedCVEs(rec.Upstream, rec.Aliases)

		for _, item := range perPkgTrack {
			// When Canonical provides database_specific.cves_map for this affected ecosystem,
			// it is the authoritative CVE list for this release (excluding CVEs that only
			// affected other Ubuntu releases covered by the same USN).
			var memberCVEs []string
			if item.hasCVEsMap {
				memberCVEs = collectMemberCVEs(nil, item.cveIDsInMap)
			} else {
				memberCVEs = topLevelCVEs
			}

			linked := false
			for _, cveID := range memberCVEs {
				k := advKey{id: strings.ToUpper(cveID), srcPkg: item.advisory.SourcePkg, track: item.track}
				if existing, ok := cveIndex[k]; ok {
					linkUSNToCVE(existing, usnID, item.advisory, item.cveSeverity[strings.ToUpper(cveID)], usnRefs)
					linked = true
				}
			}
			if !linked {
				adv := item.advisory
				adv.ID = usnID
				adv.Aliases = memberCVEs
				usnOnly = append(usnOnly, adv)
			}
		}
	}

	out := make([]model.Advisory, 0, len(cveIndex)+len(usnOnly))
	for _, adv := range cveIndex {
		out = append(out, *adv)
	}
	out = append(out, usnOnly...)

	sortAdvisories(out)
	return out
}

func sortAdvisories(out []model.Advisory) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].SourcePkg != out[j].SourcePkg {
			return out[i].SourcePkg < out[j].SourcePkg
		}
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Pocket < out[j].Pocket
	})
}

func extractAffectedForRelease(rec osvRecord, codename, releaseVer string) []extractedAffected {
	type pkgTrackKey struct {
		srcPkg string
		track  string
	}
	byKey := make(map[pkgTrackKey]extractedAffected)

	refs := make([]string, 0, len(rec.References))
	for _, ref := range rec.References {
		if u := strings.TrimSpace(ref.URL); u != "" {
			refs = append(refs, u)
		}
	}

	desc := strings.TrimSpace(rec.Summary)
	if desc == "" {
		desc = strings.TrimSpace(rec.Details)
		if len(desc) > 240 {
			desc = desc[:240] + "..."
		}
	}

	isWithdrawn := strings.TrimSpace(rec.Withdrawn) != ""

	recordSev := extractUbuntuSeverity(rec.Severity)
	if recordSev == model.SeverityUnknown && rec.DatabaseSpec != nil {
		recordSev = mapUbuntuPriority(rec.DatabaseSpec.UbuntuPriority)
	}

	for _, aff := range rec.Affected {
		matched, isPro, track, pocket := matchUbuntuEcosystem(aff.Package.Ecosystem, releaseVer)
		if !matched {
			continue
		}
		srcPkg := strings.TrimSpace(aff.Package.Name)
		if srcPkg == "" {
			continue
		}

		fixedVer := extractEcosystemFixedVersion(aff.Ranges)

		priority := ""
		availability := ""
		ecoStatus := ""
		if aff.EcosystemSpec != nil {
			priority = aff.EcosystemSpec.UbuntuPriority
			availability = aff.EcosystemSpec.Availability
			ecoStatus = aff.EcosystemSpec.Status
		}

		sev := mapUbuntuPriority(priority)
		if sev == model.SeverityUnknown {
			sev = extractUbuntuSeverity(aff.Severity)
		}
		if sev == model.SeverityUnknown {
			sev = recordSev
		}

		var cveSevMap map[string]model.Severity
		var cveIDs []string
		hasCVEsMap := false
		if aff.DatabaseSpec != nil && aff.DatabaseSpec.CVEsMap != nil && len(aff.DatabaseSpec.CVEsMap.CVEs) > 0 {
			hasCVEsMap = true
			cveSevMap = make(map[string]model.Severity, len(aff.DatabaseSpec.CVEsMap.CVEs))
			for _, c := range aff.DatabaseSpec.CVEsMap.CVEs {
				cid := normalizeSingleCVE(c.ID)
				if cid == "" {
					continue
				}
				cveIDs = append(cveIDs, cid)
				cs := extractUbuntuSeverity(c.Severity)
				if cs != model.SeverityUnknown {
					cveSevMap[strings.ToUpper(cid)] = cs
					if cs.Rank() > sev.Rank() {
						sev = cs
					}
				}
			}
		}

		if !isPro && isProAvailability(availability) {
			isPro = true
		}

		// Preserve specialized edition pockets (fips, fips-updates, realtime, ros, anbox);
		// only infer standard/ESM pocket from availability on the standard track.
		if track == "standard" {
			if availability != "" {
				if inferred := inferUbuntuPocket(isPro, availability); inferred != "" {
					pocket = inferred
				}
			} else if pocket == "" {
				pocket = inferUbuntuPocket(isPro, "")
			}
		}

		triage := mapUbuntuTriageStatus(fixedVer, ecoStatus)
		if isWithdrawn {
			triage = "not-affected"
			fixedVer = ""
		} else if fixedVer != "" && isoDateOnlyRe.MatchString(fixedVer) {
			// Guard against vendor tracker deferral dates (e.g. "2024-08-16") leaking into
			// OSV `fixed` fields — these are not valid Debian package versions.
			fixedVer = ""
			triage = "undetermined"
		}

		cand := extractedAffected{
			advisory: model.Advisory{
				SourcePkg:    srcPkg,
				Release:      codename,
				FixedVersion: fixedVer,
				Severity:     sev,
				TriageStatus: triage,
				RequiresPro:  isPro,
				Pocket:       pocket,
				Description:  desc,
				References:   refs,
			},
			track:       track,
			cveSeverity: cveSevMap,
			cveIDsInMap: cveIDs,
			hasCVEsMap:  hasCVEsMap,
		}

		k := pkgTrackKey{srcPkg: srcPkg, track: track}
		if existing, exists := byKey[k]; exists {
			// Within the standard track, prefer a non-Pro standard fix over an ESM fix.
			if existing.advisory.RequiresPro && !cand.advisory.RequiresPro && cand.advisory.FixedVersion != "" {
				byKey[k] = cand
			} else if existing.advisory.FixedVersion == "" && cand.advisory.FixedVersion != "" {
				byKey[k] = cand
			} else if existing.advisory.Severity == model.SeverityUnknown && cand.advisory.Severity != model.SeverityUnknown {
				existing.advisory.Severity = cand.advisory.Severity
				byKey[k] = existing
			}
		} else {
			byKey[k] = cand
		}
	}

	out := make([]extractedAffected, 0, len(byKey))
	for _, item := range byKey {
		out = append(out, item)
	}
	return out
}

func extractUbuntuSeverity(entries []osvSeverity) model.Severity {
	best := model.SeverityUnknown
	for _, s := range entries {
		if strings.EqualFold(strings.TrimSpace(s.Type), "Ubuntu") {
			parsed := mapUbuntuPriority(s.Score)
			if parsed.Rank() > best.Rank() {
				best = parsed
			}
		}
	}
	return best
}

// matchUbuntuEcosystem classifies Ubuntu OSV ecosystem identifiers into edition tracks:
//   - "Ubuntu:24.04:LTS" / "Ubuntu:24.04"       -> track="standard", isPro=false
//   - "Ubuntu:Pro:24.04:LTS"                    -> track="standard", isPro=true, pocket="esm"
//   - "Ubuntu:Pro:FIPS-updates:24.04:LTS"       -> track="fips",     isPro=true, pocket="fips-updates"
//   - "Ubuntu:Pro:FIPS:24.04:LTS"               -> track="fips",     isPro=true, pocket="fips"
//   - "Ubuntu:Pro:FIPS-preview:24.04:LTS"       -> track="fips",     isPro=true, pocket="fips-preview"
//   - "Ubuntu:Pro:realtime:24.04:LTS"           -> track="realtime", isPro=true, pocket="realtime"
//   - "Ubuntu:Pro:ROS:..." / "Ubuntu:Pro:Anbox" -> track="ros"/"anbox", isPro=true
func matchUbuntuEcosystem(ecosystem, releaseVer string) (matched bool, isPro bool, track string, pocket string) {
	eco := strings.TrimSpace(ecosystem)
	if eco == "" {
		return false, false, "", ""
	}
	parts := strings.Split(eco, ":")
	if len(parts) < 2 || !strings.EqualFold(parts[0], "Ubuntu") {
		return false, false, "", ""
	}

	for _, part := range parts[1:] {
		if part == releaseVer {
			matched = true
			break
		}
	}
	if !matched {
		return false, false, "", ""
	}

	isPro = len(parts) >= 3 && strings.EqualFold(parts[1], "Pro")
	track = "standard"

	if isPro {
		lowerEco := strings.ToLower(eco)
		switch {
		case strings.Contains(lowerEco, "fips-updates"):
			track = "fips"
			pocket = "fips-updates"
		case strings.Contains(lowerEco, "fips-preview"):
			track = "fips"
			pocket = "fips-preview"
		case strings.Contains(lowerEco, ":fips:"):
			track = "fips"
			pocket = "fips"
		case strings.Contains(lowerEco, "realtime"):
			track = "realtime"
			pocket = "realtime"
		case strings.Contains(lowerEco, ":ros:"):
			track = "ros"
			pocket = "ros"
		case strings.Contains(lowerEco, "anbox"):
			track = "anbox"
			pocket = "anbox"
		default:
			pocket = "esm"
		}
	}

	return true, isPro, track, pocket
}

func isProAvailability(availability string) bool {
	lower := strings.ToLower(availability)
	return strings.Contains(lower, "ubuntu pro") || strings.Contains(lower, "esm")
}

func inferUbuntuPocket(isPro bool, availability string) string {
	lower := strings.ToLower(availability)
	switch {
	case strings.Contains(lower, "esm-apps"):
		return "esm-apps"
	case strings.Contains(lower, "esm-infra") || strings.Contains(lower, "infra-only") || strings.Contains(lower, "esm infrastructure"):
		return "esm-infra"
	case strings.Contains(lower, "fips-updates"):
		return "fips-updates"
	case strings.Contains(lower, "fips"):
		return "fips"
	case isPro:
		return "esm"
	case strings.Contains(lower, "updates"):
		return "updates"
	case strings.Contains(lower, "security"):
		return "security"
	default:
		return "security"
	}
}

func extractEcosystemFixedVersion(ranges []osvRange) string {
	for _, r := range ranges {
		if !strings.EqualFold(r.Type, "ECOSYSTEM") {
			continue
		}
		for _, ev := range r.Events {
			if f := strings.TrimSpace(ev.Fixed); f != "" {
				return f
			}
		}
	}
	return ""
}

func mapUbuntuPriority(priority string) model.Severity {
	switch strings.ToLower(strings.TrimSpace(priority)) {
	case "critical":
		return model.SeverityCritical
	case "high":
		return model.SeverityHigh
	case "medium":
		return model.SeverityMedium
	case "low":
		return model.SeverityLow
	case "negligible":
		return model.SeverityNegligible
	default:
		return model.SeverityUnknown
	}
}

func mapUbuntuTriageStatus(fixedVer, ecoStatus string) string {
	if fixedVer != "" {
		return "fixed"
	}
	switch strings.ToLower(strings.TrimSpace(ecoStatus)) {
	case "not-affected", "dne":
		return "not-affected"
	case "deferred":
		return "postponed"
	case "ignored":
		return "ignored"
	case "needed", "pending", "active", "":
		return "open"
	default:
		return strings.ToLower(strings.TrimSpace(ecoStatus))
	}
}

func normalizeSingleCVE(id string) string {
	s := strings.TrimSpace(id)
	upper := strings.ToUpper(s)
	if strings.HasPrefix(upper, "UBUNTU-CVE-") {
		return s[len("UBUNTU-"):]
	}
	if strings.HasPrefix(upper, "CVE-") {
		return s
	}
	return ""
}

// normalizeCVEIDs builds the canonical CVE ID and its non-sibling aliases (UBUNTU-CVE-* + USN-*).
func normalizeCVEIDs(rawID string, aliases, upstream, related []string) (string, []string) {
	id := strings.TrimSpace(rawID)
	canonical := id
	aliasSet := make(map[string]bool)

	if strings.HasPrefix(strings.ToUpper(id), "UBUNTU-CVE-") {
		canonical = id[len("UBUNTU-"):]
		aliasSet[id] = true
	}

	addNonSibling := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || strings.EqualFold(v, canonical) {
			return
		}
		upper := strings.ToUpper(v)
		if strings.HasPrefix(upper, "CVE-") {
			return
		}
		if strings.HasPrefix(upper, "UBUNTU-CVE-") {
			if strings.EqualFold(v[len("UBUNTU-"):], canonical) {
				aliasSet[v] = true
			}
			return
		}
		aliasSet[v] = true
	}

	for _, a := range aliases {
		addNonSibling(a)
	}
	for _, u := range upstream {
		addNonSibling(u)
	}
	for _, r := range related {
		addNonSibling(r)
	}

	outAliases := make([]string, 0, len(aliasSet))
	for a := range aliasSet {
		outAliases = append(outAliases, a)
	}
	sort.Strings(outAliases)
	return canonical, outAliases
}

func extractReferencedCVEs(upstream, aliases []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, list := range [][]string{upstream, aliases} {
		for _, raw := range list {
			if cve := normalizeSingleCVE(raw); cve != "" {
				key := strings.ToUpper(cve)
				if !seen[key] {
					seen[key] = true
					out = append(out, cve)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func collectMemberCVEs(topLevel, fromMap []string) []string {
	seen := make(map[string]bool, len(topLevel)+len(fromMap))
	var out []string
	for _, list := range [][]string{topLevel, fromMap} {
		for _, cve := range list {
			key := strings.ToUpper(cve)
			if key != "" && !seen[key] {
				seen[key] = true
				out = append(out, cve)
			}
		}
	}
	sort.Strings(out)
	return out
}

func filterUSNNoticeRefs(usnID string, refs []osvReference) []string {
	lowerID := strings.ToLower(usnID)
	var out []string
	for _, ref := range refs {
		u := strings.TrimSpace(ref.URL)
		if u == "" {
			continue
		}
		lu := strings.ToLower(u)
		if strings.Contains(lu, "/notices/") || (lowerID != "" && strings.Contains(lu, lowerID)) {
			out = append(out, u)
		}
	}
	return out
}

// linkUSNToCVE attaches a single USN ID and its notice reference onto a constituent CVE
// without leaking sibling CVE IDs or sibling references. If the CVE currently holds a Pro-gated
// fix on the standard track and the USN supplies a non-Pro standard fix, prefer the standard fix.
func linkUSNToCVE(dst *model.Advisory, usnID string, usnAdv model.Advisory, cveSev model.Severity, usnRefs []string) {
	if usnID != "" && !containsCaseInsensitive(dst.Aliases, usnID) {
		dst.Aliases = append(dst.Aliases, usnID)
		sort.Strings(dst.Aliases)
	}

	if usnAdv.FixedVersion != "" {
		if dst.FixedVersion == "" || (dst.RequiresPro && !usnAdv.RequiresPro) {
			dst.FixedVersion = usnAdv.FixedVersion
			dst.TriageStatus = "fixed"
			dst.RequiresPro = usnAdv.RequiresPro
			if usnAdv.Pocket != "" {
				dst.Pocket = usnAdv.Pocket
			}
		}
	}

	if dst.Severity == model.SeverityUnknown {
		if cveSev != model.SeverityUnknown {
			dst.Severity = cveSev
		} else if usnAdv.Severity != model.SeverityUnknown {
			dst.Severity = usnAdv.Severity
		}
	}

	if dst.Description == "" && usnAdv.Description != "" {
		dst.Description = usnAdv.Description
	}

	for _, ref := range usnRefs {
		if !containsExact(dst.References, ref) {
			dst.References = append(dst.References, ref)
		}
	}
}

func mergeSameCVE(dst *model.Advisory, src model.Advisory) {
	for _, a := range src.Aliases {
		if !containsCaseInsensitive(dst.Aliases, a) && !strings.EqualFold(a, dst.ID) {
			dst.Aliases = append(dst.Aliases, a)
		}
	}
	sort.Strings(dst.Aliases)

	if src.FixedVersion != "" {
		if dst.FixedVersion == "" || (dst.RequiresPro && !src.RequiresPro) {
			dst.FixedVersion = src.FixedVersion
			dst.TriageStatus = "fixed"
			dst.RequiresPro = src.RequiresPro
			if src.Pocket != "" {
				dst.Pocket = src.Pocket
			}
		}
	}
	if dst.Severity == model.SeverityUnknown && src.Severity != model.SeverityUnknown {
		dst.Severity = src.Severity
	}
	if dst.Description == "" && src.Description != "" {
		dst.Description = src.Description
	}
	for _, r := range src.References {
		if !containsExact(dst.References, r) {
			dst.References = append(dst.References, r)
		}
	}
}

func containsCaseInsensitive(items []string, target string) bool {
	for _, s := range items {
		if strings.EqualFold(s, target) {
			return true
		}
	}
	return false
}

func containsExact(items []string, target string) bool {
	for _, s := range items {
		if s == target {
			return true
		}
	}
	return false
}

func countActionable(advisories []model.Advisory) int {
	n := 0
	for _, a := range advisories {
		if a.TriageStatus == "not-affected" || a.TriageStatus == "undetermined" {
			continue
		}
		n++
	}
	return n
}
