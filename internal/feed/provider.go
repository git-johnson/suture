package feed

import (
	"context"
	"fmt"
	"net/http"

	"github.com/git-johnson/suture/internal/config"
	"github.com/git-johnson/suture/internal/model"
)

// SyncOptions controls how upstream advisory feeds are refreshed.
type SyncOptions struct {
	Force bool // Bypass conditional GET headers and force a full re-download.
}

// FeedProvider synchronizes and loads normalized advisories for a distro family.
type FeedProvider interface {
	Sync(ctx context.Context, host model.HostInfo, opts SyncOptions) (model.FeedMetadata, error)
	Load(ctx context.Context, host model.HostInfo) ([]model.Advisory, model.FeedMetadata, error)
}

// AllAdvisoriesLoader is an optional extension implemented by providers to include
// not-affected and undetermined entries for `suture info <ID>`.
type AllAdvisoriesLoader interface {
	LoadAll(ctx context.Context, host model.HostInfo) ([]model.Advisory, model.FeedMetadata, error)
}

// SourceFilteredLoader is an optional extension implemented by providers to materialize
// advisories only for the host's installed source packages, drastically reducing load time
// and memory usage on full release feeds.
type SourceFilteredLoader interface {
	LoadForSources(ctx context.Context, host model.HostInfo, sources map[string]bool) ([]model.Advisory, model.FeedMetadata, error)
}

// NewProvider returns the appropriate FeedProvider for the given base distribution.
func NewProvider(baseDistro string, cfg config.Config, httpClient *http.Client) (FeedProvider, error) {
	cache := NewCache(cfg.CacheDir, cfg.CacheTTL)
	if httpClient == nil {
		httpClient = defaultHTTPClient()
	}

	switch baseDistro {
	case "debian":
		url := DefaultDebianTrackerURL
		dsaURL := DefaultDebianDSAListURL
		dlaURL := DefaultDebianDLAListURL
		if cfg.Mirrors.Debian != "" {
			url = cfg.Mirrors.Debian
			// In custom/air-gapped mirror mode, only fetch DSA/DLA lists if explicitly configured.
			dsaURL = cfg.Mirrors.DebianDSA
			dlaURL = cfg.Mirrors.DebianDLA
		} else {
			if cfg.Mirrors.DebianDSA != "" {
				dsaURL = cfg.Mirrors.DebianDSA
			}
			if cfg.Mirrors.DebianDLA != "" {
				dlaURL = cfg.Mirrors.DebianDLA
			}
		}
		return &DebianProvider{
			SourceURL:  url,
			DSAListURL: dsaURL,
			DLAListURL: dlaURL,
			Cache:      cache,
			Client:     httpClient,
		}, nil
	case "ubuntu":
		url := DefaultUbuntuOSVURL
		if cfg.Mirrors.Ubuntu != "" {
			url = cfg.Mirrors.Ubuntu
		}
		return &UbuntuProvider{
			SourceURL: url,
			Cache:     cache,
			Client:    httpClient,
		}, nil
	default:
		return nil, fmt.Errorf("no feed provider available for base distro %q", baseDistro)
	}
}
