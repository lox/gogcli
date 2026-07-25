package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/steipete/gogcli/internal/app"
	"github.com/steipete/gogcli/internal/config"
	"github.com/steipete/gogcli/internal/googleapi"
	"github.com/steipete/gogcli/internal/googleauth"
	"github.com/steipete/gogcli/internal/secrets"
)

func openAuthSecretsStore(ctx context.Context) (secrets.Store, error) {
	if runtime, ok := app.FromContext(ctx); ok && runtime.Auth.OpenSecretsStore != nil {
		return runtime.Auth.OpenSecretsStore()
	}
	return nil, errRuntimeRequired
}

func configuredAccessTokenCacheDir(ctx context.Context) (string, error) {
	configStore, err := commandConfigStore(ctx)
	if err != nil {
		return "", err
	}

	cfg, err := configStore.Read()
	if err != nil {
		return "", err
	}

	if !cfg.AccessTokenCache {
		return "", nil
	}

	layout, err := commandLayout(ctx, config.PathKindState)
	if err != nil {
		return "", err
	}

	return layout.AccessTokenCacheDir(), nil
}

func clearAccessTokenCache(ctx context.Context) error {
	layout, err := commandLayout(ctx, config.PathKindState)
	if err != nil {
		if errors.Is(err, errRuntimeRequired) || errors.Is(err, errIncompleteRuntimeLayout) {
			return nil
		}

		return err
	}

	return os.RemoveAll(layout.AccessTokenCacheDir())
}

type accessTokenCacheStatus struct {
	Enabled bool
	Dir     string
	Summary googleapi.AccessTokenCacheSummary
}

func inspectConfiguredAccessTokenCache(ctx context.Context, cfg config.File) (accessTokenCacheStatus, error) {
	status := accessTokenCacheStatus{Enabled: cfg.AccessTokenCache}
	layout, err := commandLayout(ctx, config.PathKindState)
	if err != nil {
		if errors.Is(err, errRuntimeRequired) || errors.Is(err, errIncompleteRuntimeLayout) {
			return status, nil
		}

		return status, err
	}
	status.Dir = layout.AccessTokenCacheDir()
	status.Summary, err = googleapi.InspectAccessTokenCache(status.Dir, time.Now())
	if err != nil {
		return status, err
	}

	return status, nil
}

func guardNonInteractiveOnePassword(runtime *app.Runtime, noInput bool) error {
	if !noInput {
		return nil
	}
	backend, err := runtimeKeyringBackendInfo(runtime)
	if err != nil || backend.Value != secrets.KeyringBackendOnePassword {
		return err
	}
	if configErr := configureRuntimeConfig(runtime); configErr != nil {
		return configErr
	}
	cfg, err := runtime.Config.Read()
	if err != nil {
		return err
	}
	authMode := secrets.NormalizeOnePasswordAuthMode(cfg.OnePasswordAuth)
	if envMode := secrets.NormalizeOnePasswordAuthMode(os.Getenv(secrets.OnePasswordAuthEnv)); envMode != "" {
		authMode = envMode
	}
	if authMode == "service-account" {
		return nil
	}
	if authMode == literalAuto {
		if strings.TrimSpace(os.Getenv(secrets.OnePasswordServiceAccountEnv)) != "" {
			return nil
		}
		account := strings.TrimSpace(cfg.OnePasswordAccount)
		if envAccount := strings.TrimSpace(os.Getenv(secrets.OnePasswordAccountEnv)); envAccount != "" {
			account = envAccount
		}
		if account == "" {
			return nil
		}
	}

	return errors.New("1Password desktop authorization would require interaction but --no-input is set; retry once without --no-input to approve gog, or use 1Password service-account auth")
}

func installNonInteractiveSecretStoreGuards(runtime *app.Runtime, noInput bool) {
	if !noInput {
		return
	}

	baseOpenSecretsStore := runtime.Auth.OpenSecretsStore
	baseOpenSecretStore := runtime.Auth.OpenSecretStore
	runtime.Auth.OpenSecretsStore = func() (secrets.Store, error) {
		if err := guardNonInteractiveOnePassword(runtime, true); err != nil {
			return nil, err
		}

		return baseOpenSecretsStore()
	}
	runtime.Auth.OpenSecretStore = func() (secrets.SecretStore, error) {
		if err := guardNonInteractiveOnePassword(runtime, true); err != nil {
			return nil, err
		}

		return baseOpenSecretStore()
	}
}

func authorizeGoogleAccount(ctx context.Context, opts googleauth.AuthorizeOptions) (string, error) {
	if err := bindManualAuthStateStore(ctx, &opts); err != nil {
		return "", err
	}
	if runtime, ok := app.FromContext(ctx); ok && runtime.Auth.AuthorizeGoogle != nil {
		return runtime.Auth.AuthorizeGoogle(ctx, opts)
	}
	return "", fmt.Errorf("%w: Google authorization", errRuntimeServiceRequired)
}

func bindManualAuthStateStore(ctx context.Context, opts *googleauth.AuthorizeOptions) error {
	if !opts.Manual || opts.ManualStateStore != nil {
		return nil
	}
	layout, err := commandLayout(ctx, config.PathKindConfig)
	if err != nil {
		return err
	}
	store, err := googleauth.NewManualStateStore(layout)
	if err != nil {
		return err
	}
	opts.ManualStateStore = store
	return nil
}

func fetchAuthIdentity(
	ctx context.Context,
	client string,
	refreshToken string,
	scopes []string,
	timeout time.Duration,
) (googleauth.Identity, error) {
	if runtime, ok := app.FromContext(ctx); ok && runtime.Auth.FetchAuthorizedIdentity != nil {
		return runtime.Auth.FetchAuthorizedIdentity(ctx, client, refreshToken, scopes, timeout)
	}
	return googleauth.Identity{}, fmt.Errorf("%w: authorized identity", errRuntimeServiceRequired)
}

func ensureKeychainAccessIfNeeded(ctx context.Context) error {
	backendInfo, err := resolveKeyringBackendInfo(ctx)
	if err != nil {
		return fmt.Errorf("resolve keyring backend: %w", err)
	}
	if backendInfo.Value == strFile || backendInfo.Value == secrets.KeyringBackendOnePassword {
		return nil
	}
	if runtime, ok := app.FromContext(ctx); ok && runtime.Auth.EnsureKeychainAccess != nil {
		return runtime.Auth.EnsureKeychainAccess(ctx)
	}
	return fmt.Errorf("%w: keychain access", errRuntimeServiceRequired)
}

func resolveKeyringBackendInfo(ctx context.Context) (secrets.KeyringBackendInfo, error) {
	if runtime, ok := app.FromContext(ctx); ok {
		return runtimeKeyringBackendInfo(runtime)
	}
	return secrets.KeyringBackendInfo{}, errRuntimeRequired
}

func normalizeEmail(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

const (
	authTypeOAuth               = "oauth"
	authTypeServiceAccount      = "service_account"
	authTypeOAuthServiceAccount = "oauth+service_account"
)

type AuthCmd struct {
	Setup       AuthSetupCmd          `cmd:"" name:"setup" help:"Guide Google Cloud, OAuth client, and account setup"`
	Credentials AuthCredentialsCmd    `cmd:"" name:"credentials" help:"Manage OAuth client credentials"`
	Add         AuthAddCmd            `cmd:"" name:"add" help:"Authorize and store a refresh token"`
	Import      AuthImportCmd         `cmd:"" name:"import" help:"Import a required refresh token and optional current access token non-interactively"`
	Services    AuthServicesCmd       `cmd:"" name:"services" help:"List supported auth services and scopes"`
	List        AuthListCmd           `cmd:"" name:"list" help:"List stored accounts"`
	Doctor      AuthDoctorCmd         `cmd:"" name:"doctor" help:"Diagnose auth, keyring, and refresh-token issues"`
	Aliases     AuthAliasCmd          `cmd:"" name:"alias" help:"Manage account aliases"`
	Status      AuthStatusCmd         `cmd:"" name:"status" help:"Show auth configuration and keyring backend"`
	Keyring     AuthKeyringCmd        `cmd:"" name:"keyring" help:"Configure keyring backend"`
	Remove      AuthRemoveCmd         `cmd:"" name:"remove" help:"Remove a stored refresh token"`
	Tokens      AuthTokensCmd         `cmd:"" name:"tokens" help:"Manage stored refresh tokens"`
	Manage      AuthManageCmd         `cmd:"" name:"manage" help:"Open interactive accounts manager in browser" aliases:"login"`
	ServiceAcct AuthServiceAccountCmd `cmd:"" name:"service-account" help:"Configure service account (Workspace only; domain-wide delegation)"`
	Keep        AuthKeepCmd           `cmd:"" name:"keep" help:"Configure service account for Google Keep (Workspace only)"`
}

func parseAuthServices(servicesCSV string) ([]googleauth.Service, error) {
	trimmed := strings.ToLower(strings.TrimSpace(servicesCSV))
	if trimmed == "" || trimmed == "user" || trimmed == "all-user" || trimmed == literalAll {
		return googleauth.UserServices(), nil
	}

	parts := strings.Split(servicesCSV, ",")
	seen := make(map[googleauth.Service]struct{})
	out := make([]googleauth.Service, 0, len(parts))
	for _, p := range parts {
		svc, err := googleauth.ParseService(p)
		if err != nil {
			return nil, usage(err.Error())
		}
		switch svc {
		case googleauth.ServiceAdmin, googleauth.ServiceGroups, googleauth.ServiceKeep:
			return nil, usage(fmt.Sprintf("%s auth is Workspace/service-account-only. Use: gog auth service-account set <email> --key <service-account.json>", svc))
		}
		if _, ok := seen[svc]; ok {
			continue
		}
		seen[svc] = struct{}{}
		out = append(out, svc)
	}

	return out, nil
}

func splitCommaList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make([]string, 0)
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\t' || r == ' '
	})
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		out = append(out, f)
	}
	return out
}
