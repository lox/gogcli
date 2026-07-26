package googleapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

const accessTokenCacheMinTTL = 5 * time.Minute

type accessTokenCacheEntry struct {
	AccessToken   string    `json:"access_token"`
	Expiry        time.Time `json:"expiry"`
	GrantedScopes []string  `json:"granted_scopes,omitempty"`
}

// AccessTokenCacheSummary describes cache health without exposing tokens.
type AccessTokenCacheSummary struct {
	Entries        int       `json:"entries"`
	ValidEntries   int       `json:"valid_entries"`
	ExpiredEntries int       `json:"expired_entries"`
	InvalidEntries int       `json:"invalid_entries"`
	NextExpiry     time.Time `json:"next_expiry,omitempty"`
}

// InspectAccessTokenCache reports cache health without returning token values.
func InspectAccessTokenCache(dir string, now time.Time) (AccessTokenCacheSummary, error) {
	var summary AccessTokenCacheSummary

	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return summary, nil
		}

		return summary, fmt.Errorf("read access token cache directory: %w", err)
	}

	for _, file := range entries {
		if file.IsDir() || filepath.Ext(file.Name()) != ".json" {
			continue
		}

		summary.Entries++

		data, readErr := os.ReadFile(filepath.Join(dir, file.Name())) //nolint:gosec // file names come from ReadDir for the configured cache directory.
		if readErr != nil {
			summary.InvalidEntries++

			continue
		}

		var entry accessTokenCacheEntry
		if json.Unmarshal(data, &entry) != nil || strings.TrimSpace(entry.AccessToken) == "" || entry.Expiry.IsZero() {
			summary.InvalidEntries++

			continue
		}

		if !entry.valid(now) {
			summary.ExpiredEntries++

			continue
		}

		summary.ValidEntries++
		if summary.NextExpiry.IsZero() || entry.Expiry.Before(summary.NextExpiry) {
			summary.NextExpiry = entry.Expiry
		}
	}

	return summary, nil
}

type accessTokenCachingSource struct {
	base          oauth2.TokenSource
	dir           string
	client        string
	email         string
	requiredScope []string
	grantedScopes []string
}

func cachedAccessTokenSource(dir, client, email string, requiredScopes []string, requireStoredGrant bool, now time.Time) (oauth2.TokenSource, bool) {
	entry, err := readAccessTokenCache(dir, client, email, requiredScopes)
	if err != nil {
		slog.Debug("access token cache miss", "reason", "not_found_or_invalid", "email", email, "client", client)
		return nil, false
	}

	if !entry.valid(now) {
		slog.Debug("access token cache miss", "reason", "expired_or_near_expiry", "email", email, "client", client, "expiry", entry.Expiry)
		return nil, false
	}

	if requireStoredGrant && !scopesContainAll(entry.GrantedScopes, requiredScopes) {
		slog.Debug("access token cache miss", "reason", "insufficient_cached_scopes", "email", email, "client", client)
		return nil, false
	}

	return oauth2.StaticTokenSource(&oauth2.Token{
		AccessToken: entry.AccessToken,
		Expiry:      entry.Expiry,
	}), true
}

func newAccessTokenCachingSource(base oauth2.TokenSource, dir, client, email string, requiredScopes []string, grantedScopes []string) oauth2.TokenSource {
	if strings.TrimSpace(dir) == "" {
		return base
	}

	return &accessTokenCachingSource{
		base:          base,
		dir:           dir,
		client:        client,
		email:         email,
		requiredScope: normalizeScopeList(requiredScopes),
		grantedScopes: normalizeScopeList(grantedScopes),
	}
}

func (s *accessTokenCachingSource) Token() (*oauth2.Token, error) {
	tok, err := s.base.Token()
	if err != nil {
		return nil, fmt.Errorf("get token from base source: %w", err)
	}

	grantedScopes := tokenGrantedScopes(tok)
	if len(grantedScopes) == 0 {
		grantedScopes = s.grantedScopes
	}

	if err := writeAccessTokenCache(s.dir, s.client, s.email, s.requiredScope, grantedScopes, tok); err != nil {
		slog.Debug("write access token cache failed", "err", err)
	}

	return tok, nil
}

func (s *accessTokenCachingSource) ForceRefresh(ctx context.Context) error {
	refresher, ok := s.base.(interface {
		ForceRefresh(context.Context) error
	})
	if !ok {
		return errBaseTokenSourceCannotForceRefresh
	}

	if err := refresher.ForceRefresh(ctx); err != nil {
		return fmt.Errorf("force refresh base token source: %w", err)
	}

	_, err := s.Token()

	return err
}

func readAccessTokenCache(dir, client, email string, requiredScopes []string) (accessTokenCacheEntry, error) {
	if strings.TrimSpace(dir) == "" {
		return accessTokenCacheEntry{}, errAccessTokenCacheDisabled
	}

	data, err := os.ReadFile(accessTokenCachePath(dir, client, email, requiredScopes))
	if err != nil {
		return accessTokenCacheEntry{}, fmt.Errorf("read access token cache: %w", err)
	}

	var entry accessTokenCacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return accessTokenCacheEntry{}, fmt.Errorf("decode access token cache: %w", err)
	}

	return entry, nil
}

func writeAccessTokenCache(dir, client, email string, requiredScopes []string, grantedScopes []string, tok *oauth2.Token) error {
	if strings.TrimSpace(dir) == "" || tok == nil {
		return errAccessTokenCacheDisabled
	}

	entry := accessTokenCacheEntry{
		AccessToken:   strings.TrimSpace(tok.AccessToken),
		Expiry:        tok.Expiry,
		GrantedScopes: normalizeScopeList(grantedScopes),
	}
	if !entry.valid(time.Now()) {
		return errAccessTokenCacheInvalid
	}

	if err := os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // dir is the configured private state directory.
		return fmt.Errorf("ensure access token cache dir: %w", err)
	}

	data, err := json.Marshal(entry) //nolint:gosec // cache intentionally stores only short-lived Google access tokens.
	if err != nil {
		return fmt.Errorf("encode access token cache: %w", err)
	}

	data = append(data, '\n')

	path := accessTokenCachePath(dir, client, email, requiredScopes)

	tmp, err := os.CreateTemp(dir, ".access-token-*.tmp")
	if err != nil {
		return fmt.Errorf("create access token cache temp file: %w", err)
	}

	tmpPath := tmp.Name()
	committed := false

	defer func() {
		if !committed {
			_ = os.Remove(tmpPath) //nolint:gosec // tmpPath was returned by os.CreateTemp above.
		}
	}()

	if chmodErr := tmp.Chmod(0o600); chmodErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod access token cache temp file: %w", chmodErr)
	}

	if _, writeErr := tmp.Write(data); writeErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("write access token cache temp file: %w", writeErr)
	}

	if closeErr := tmp.Close(); closeErr != nil {
		return fmt.Errorf("close access token cache temp file: %w", closeErr)
	}

	if renameErr := os.Rename(tmpPath, path); renameErr != nil { //nolint:gosec // both paths are within the configured cache directory.
		return fmt.Errorf("replace access token cache file: %w", renameErr)
	}

	committed = true

	return nil
}

func accessTokenCachePath(dir, client, email string, requiredScopes []string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		strings.TrimSpace(client),
		strings.ToLower(strings.TrimSpace(email)),
		strings.Join(normalizeScopeList(requiredScopes), "\n"),
	}, "\x00")))

	return filepath.Join(dir, fmt.Sprintf("%x.json", sum))
}

func (e accessTokenCacheEntry) valid(now time.Time) bool {
	if strings.TrimSpace(e.AccessToken) == "" || e.Expiry.IsZero() {
		return false
	}

	return e.Expiry.After(now.Add(accessTokenCacheMinTTL))
}

var (
	errAccessTokenCacheDisabled = errors.New("access token cache disabled")
	errAccessTokenCacheInvalid  = errors.New("access token cache invalid")
)
