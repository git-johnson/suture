package feed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/git-johnson/suture/internal/buildinfo"
	"github.com/git-johnson/suture/internal/model"
)

const (
	metadataFilename = "metadata.json"
)

var (
	// ErrCacheMiss indicates no cached advisory feed exists yet; the operator should run `suture sync`.
	ErrCacheMiss = errors.New("advisory feed cache not found; run 'suture sync' first")
)

// Cache manages on-disk feed payloads and metadata.json with non-root XDG fallback.
type Cache struct {
	PrimaryDir string
	TTL        time.Duration
}

// NewCache creates a Cache rooted at primaryDir with the given staleness TTL.
func NewCache(primaryDir string, ttl time.Duration) *Cache {
	if primaryDir == "" {
		primaryDir = "/var/cache/suture"
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &Cache{
		PrimaryDir: primaryDir,
		TTL:        ttl,
	}
}

func defaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Minute,
	}
}

// fallbackDir returns $XDG_CACHE_HOME/suture or $HOME/.cache/suture.
func fallbackDir() string {
	if xdg := os.Getenv("XDG_CACHE_HOME"); xdg != "" {
		return filepath.Join(xdg, "suture")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache", "suture")
	}
	return ""
}

// ResolveWriteDir ensures and returns a writable cache directory, falling back to XDG cache
// when PrimaryDir is not writable (e.g., non-root invocations).
func (c *Cache) ResolveWriteDir() (string, error) {
	if err := ensureWritableDir(c.PrimaryDir); err == nil {
		return c.PrimaryDir, nil
	} else {
		fb := fallbackDir()
		if fb == "" || fb == c.PrimaryDir {
			return "", fmt.Errorf("cache dir %q not writable: %w", c.PrimaryDir, err)
		}
		if fbErr := ensureWritableDir(fb); fbErr != nil {
			return "", fmt.Errorf("neither cache dir %q (%v) nor fallback %q (%w) is writable", c.PrimaryDir, err, fb, fbErr)
		}
		return fb, nil
	}
}

// ResolveReadDir returns the directory containing the given filename, preferring PrimaryDir
// if present and otherwise checking the XDG fallback directory.
func (c *Cache) ResolveReadDir(filename string) (string, error) {
	if fileExists(filepath.Join(c.PrimaryDir, filename)) {
		return c.PrimaryDir, nil
	}
	if fb := fallbackDir(); fb != "" && fb != c.PrimaryDir {
		if fileExists(filepath.Join(fb, filename)) {
			return fb, nil
		}
	}
	return "", ErrCacheMiss
}

func ensureWritableDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".suture-write-check-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(name)
	return nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// ReadMetadata loads metadata.json from the cache directory.
func (c *Cache) ReadMetadata() (model.FeedMetadata, string, error) {
	dir, err := c.ResolveReadDir(metadataFilename)
	if err != nil {
		return model.FeedMetadata{}, "", err
	}
	data, err := os.ReadFile(filepath.Join(dir, metadataFilename))
	if err != nil {
		return model.FeedMetadata{}, "", fmt.Errorf("read metadata: %w", err)
	}
	var meta model.FeedMetadata
	if err := json.Unmarshal(data, &meta); err != nil {
		return model.FeedMetadata{}, "", fmt.Errorf("parse metadata: %w", err)
	}
	return meta, dir, nil
}

// WriteMetadata atomically writes metadata.json into dir.
func (c *Cache) WriteMetadata(dir string, meta model.FeedMetadata) error {
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(filepath.Join(dir, metadataFilename), data)
}

// WritePayload atomically writes a payload file into dir.
func (c *Cache) WritePayload(dir, filename string, data []byte) error {
	return writeFileAtomic(filepath.Join(dir, filename), data)
}

// ReadPayload reads a cached payload file from whichever cache directory holds it.
func (c *Cache) ReadPayload(filename string) ([]byte, error) {
	dir, err := c.ResolveReadDir(filename)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(dir, filename))
}

func writeFileAtomic(dest string, data []byte) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".suture-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// IsStale reports whether meta.UpdatedAt exceeds the configured cache TTL.
func (c *Cache) IsStale(meta model.FeedMetadata, now time.Time) bool {
	if meta.UpdatedAt.IsZero() {
		return true
	}
	if now.IsZero() {
		now = time.Now()
	}
	return now.Sub(meta.UpdatedAt) > c.TTL
}

// WarnIfStale emits a human warning to w (typically stderr) if the cached feed is stale.
func (c *Cache) WarnIfStale(w io.Writer, meta model.FeedMetadata, now time.Time) bool {
	if !c.IsStale(meta, now) {
		return false
	}
	if w != nil {
		if now.IsZero() {
			now = time.Now()
		}
		age := now.Sub(meta.UpdatedAt).Round(time.Minute)
		fmt.Fprintf(w, "warning: cached advisory feed is %s old (TTL: %s); run 'suture sync' to refresh\n", age, c.TTL)
	}
	return true
}

// FetchResult holds the response from a conditional HTTP GET.
type FetchResult struct {
	Body         []byte
	ETag         string
	LastModified string
	NotModified  bool
}

// FetchConditional performs an HTTP GET with optional If-None-Match and If-Modified-Since headers.
func FetchConditional(ctx context.Context, client *http.Client, url string, etag, lastModified string, force bool) (FetchResult, error) {
	if client == nil {
		client = defaultHTTPClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return FetchResult{}, fmt.Errorf("build request for %s: %w", url, err)
	}
	req.Header.Set("User-Agent", buildinfo.UserAgent())
	if !force {
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		if lastModified != "" {
			req.Header.Set("If-Modified-Since", lastModified)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return FetchResult{}, fmt.Errorf("fetch %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return FetchResult{
			ETag:         firstNonEmpty(resp.Header.Get("ETag"), etag),
			LastModified: firstNonEmpty(resp.Header.Get("Last-Modified"), lastModified),
			NotModified:  true,
		}, nil
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return FetchResult{}, fmt.Errorf("fetch %s returned HTTP %d: %s", url, resp.StatusCode, string(snippet))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return FetchResult{}, fmt.Errorf("read response body from %s: %w", url, err)
	}

	return FetchResult{
		Body:         body,
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
		NotModified:  false,
	}, nil
}

// FetchFileResult holds the metadata and temporary file path from a streamed conditional HTTP GET.
type FetchFileResult struct {
	FilePath     string
	ETag         string
	LastModified string
	NotModified  bool
}

// FetchConditionalToFile streams an HTTP GET response directly into a temporary file under tempDir
// to avoid buffering large archives in RAM. The caller must remove FilePath when non-empty.
func FetchConditionalToFile(ctx context.Context, client *http.Client, url string, etag, lastModified string, force bool, tempDir string) (FetchFileResult, error) {
	if client == nil {
		client = defaultHTTPClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return FetchFileResult{}, fmt.Errorf("build request for %s: %w", url, err)
	}
	req.Header.Set("User-Agent", buildinfo.UserAgent())
	if !force {
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		if lastModified != "" {
			req.Header.Set("If-Modified-Since", lastModified)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return FetchFileResult{}, fmt.Errorf("fetch %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return FetchFileResult{
			ETag:         firstNonEmpty(resp.Header.Get("ETag"), etag),
			LastModified: firstNonEmpty(resp.Header.Get("Last-Modified"), lastModified),
			NotModified:  true,
		}, nil
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return FetchFileResult{}, fmt.Errorf("fetch %s returned HTTP %d: %s", url, resp.StatusCode, string(snippet))
	}

	if tempDir != "" {
		if err := os.MkdirAll(tempDir, 0o755); err != nil {
			return FetchFileResult{}, err
		}
	}
	tmp, err := os.CreateTemp(tempDir, ".suture-download-*")
	if err != nil {
		return FetchFileResult{}, fmt.Errorf("create temp file for %s: %w", url, err)
	}
	tmpPath := tmp.Name()
	if _, err := io.Copy(tmp, resp.Body); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return FetchFileResult{}, fmt.Errorf("stream response body from %s: %w", url, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return FetchFileResult{}, fmt.Errorf("close temp file for %s: %w", url, err)
	}

	return FetchFileResult{
		FilePath:     tmpPath,
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
		NotModified:  false,
	}, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
