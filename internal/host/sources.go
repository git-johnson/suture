package host

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// DefaultAPTSourcesRoot is the standard APT configuration directory.
const DefaultAPTSourcesRoot = "/etc/apt"

// APTSource represents a parsed repository URI entry from sources.list or DEB822 .sources files.
type APTSource struct {
	URI     string
	Suites  []string
	Enabled bool
	File    string
}

// ProESMStatus summarizes which Ubuntu Pro pockets are active in APT sources.
type ProESMStatus struct {
	Attached bool
	Infra    bool
	Apps     bool
	FIPS     bool
}

// DetectProESMAttached inspects sources.list and sources.list.d/*.{list,sources} under aptDir
// and returns true if any active repository points to esm.ubuntu.com.
func DetectProESMAttached(aptDir string) (bool, error) {
	st, err := DetectProESMStatus(aptDir)
	return st.Attached, err
}

// DetectProESMStatus inspects active APT sources and reports overall ESM attachment plus
// whether esm-infra, esm-apps, and/or FIPS pockets are configured.
func DetectProESMStatus(aptDir string) (ProESMStatus, error) {
	sources, err := ParseAPTSources(aptDir)
	if err != nil {
		return ProESMStatus{}, err
	}
	var st ProESMStatus
	for _, src := range sources {
		if !src.Enabled {
			continue
		}
		uri := strings.ToLower(src.URI)
		if !strings.Contains(uri, "esm.ubuntu.com") {
			continue
		}
		st.Attached = true
		if strings.Contains(uri, "/infra") {
			st.Infra = true
		}
		if strings.Contains(uri, "/apps") {
			st.Apps = true
		}
		if strings.Contains(uri, "/fips") {
			st.FIPS = true
		}
		for _, suite := range src.Suites {
			ls := strings.ToLower(suite)
			if strings.Contains(ls, "infra") {
				st.Infra = true
			}
			if strings.Contains(ls, "apps") {
				st.Apps = true
			}
			if strings.Contains(ls, "fips") {
				st.FIPS = true
			}
		}
	}
	return st, nil
}

// ParseAPTSources parses /etc/apt/sources.list and /etc/apt/sources.list.d/*.{list,sources}.
func ParseAPTSources(aptDir string) ([]APTSource, error) {
	if aptDir == "" {
		aptDir = DefaultAPTSourcesRoot
	}

	var all []APTSource

	legacyMain := filepath.Join(aptDir, "sources.list")
	if entries, err := parseLegacySourcesFile(legacyMain); err == nil {
		all = append(all, entries...)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	sourcesDir := filepath.Join(aptDir, "sources.list.d")
	dirEntries, err := os.ReadDir(sourcesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return all, nil
		}
		return nil, err
	}

	for _, de := range dirEntries {
		if de.IsDir() {
			continue
		}
		fullPath := filepath.Join(sourcesDir, de.Name())
		switch strings.ToLower(filepath.Ext(de.Name())) {
		case ".list":
			entries, err := parseLegacySourcesFile(fullPath)
			if err != nil {
				return nil, err
			}
			all = append(all, entries...)
		case ".sources":
			entries, err := parseDEB822SourcesFile(fullPath)
			if err != nil {
				return nil, err
			}
			all = append(all, entries...)
		}
	}

	return all, nil
}

func parseLegacySourcesFile(path string) ([]APTSource, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var sources []APTSource
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip inline comments.
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}

		// Legacy format: deb [options...] uri suite [components...]
		fields := tokenizeLegacySourceLine(line)
		if len(fields) < 3 {
			continue
		}
		pkgType := fields[0]
		if pkgType != "deb" && pkgType != "deb-src" {
			continue
		}

		idx := 1
		if strings.HasPrefix(fields[idx], "[") {
			idx++
		}
		if idx+1 >= len(fields) {
			continue
		}

		uri := fields[idx]
		suite := fields[idx+1]
		sources = append(sources, APTSource{
			URI:     uri,
			Suites:  []string{suite},
			Enabled: true,
			File:    path,
		})
	}
	return sources, scanner.Err()
}

// tokenizeLegacySourceLine splits a legacy sources.list line while keeping `[opt=val ...]` as a single token.
func tokenizeLegacySourceLine(line string) []string {
	var tokens []string
	var cur strings.Builder
	inBracket := false

	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '[':
			inBracket = true
			cur.WriteByte(c)
		case c == ']' && inBracket:
			inBracket = false
			cur.WriteByte(c)
		case (c == ' ' || c == '\t') && !inBracket:
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func parseDEB822SourcesFile(path string) ([]APTSource, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var sources []APTSource
	stanza := make(map[string]string)
	var lastKey string

	flushStanza := func() {
		if len(stanza) == 0 {
			return
		}
		enabled := true
		if val, ok := stanza["enabled"]; ok {
			v := strings.ToLower(strings.TrimSpace(val))
			if v == "no" || v == "false" || v == "0" {
				enabled = false
			}
		}
		uris := strings.Fields(stanza["uris"])
		suites := strings.Fields(stanza["suites"])
		for _, uri := range uris {
			sources = append(sources, APTSource{
				URI:     uri,
				Suites:  suites,
				Enabled: enabled,
				File:    path,
			})
		}
		stanza = make(map[string]string)
		lastKey = ""
	}

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			flushStanza()
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Continuation line (leading space or tab)
		if (strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")) && lastKey != "" {
			stanza[lastKey] = stanza[lastKey] + " " + trimmed
			continue
		}
		colon := strings.Index(raw, ":")
		if colon <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(raw[:colon]))
		val := strings.TrimSpace(raw[colon+1:])
		stanza[key] = val
		lastKey = key
	}
	flushStanza()

	return sources, scanner.Err()
}
