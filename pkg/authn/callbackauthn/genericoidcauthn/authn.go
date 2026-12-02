// Package genericoidcauthn implements OIDC login for any standards-compliant
// identity provider (Logto, Keycloak, Authentik, ...) in the community build.
// It is derived from googlecallbackauthn (MIT) with a configurable issuer.
package genericoidcauthn

import (
	"context"
	"log/slog"
	"net/url"
	"path"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/SigNoz/signoz/pkg/authn"
	"github.com/SigNoz/signoz/pkg/errors"
	"github.com/SigNoz/signoz/pkg/factory"
	"github.com/SigNoz/signoz/pkg/global"
	"github.com/SigNoz/signoz/pkg/http/client"
	"github.com/SigNoz/signoz/pkg/types/authtypes"
	"github.com/SigNoz/signoz/pkg/valuer"
)

const redirectPath string = "/api/v1/complete/oidc"

// shortcut: fixed scopes; IdPs that only emit group/role claims for extra scopes
// (e.g. Logto "roles") need a scopes field on OIDCConfig before group mapping works.
var scopes = []string{oidc.ScopeOpenID, "email", "profile"}

var _ authn.CallbackAuthN = (*AuthN)(nil)

type AuthN struct {
	store        authtypes.AuthNStore
	settings     factory.ScopedProviderSettings
	httpClient   *client.Client
	globalConfig global.Config
}

func New(ctx context.Context, store authtypes.AuthNStore, providerSettings factory.ProviderSettings, globalConfig global.Config) (*AuthN, error) {
	settings := factory.NewScopedProviderSettings(providerSettings, "github.com/SigNoz/signoz/pkg/authn/callbackauthn/genericoidcauthn")

	httpClient, err := client.New(settings.Logger(), providerSettings.TracerProvider, providerSettings.MeterProvider)
	if err != nil {
		return nil, err
	}

	return &AuthN{
		store:        store,
		settings:     settings,
		httpClient:   httpClient,
		globalConfig: globalConfig,
	}, nil
}

func (a *AuthN) LoginURL(ctx context.Context, siteURL *url.URL, authDomain *authtypes.AuthDomain) (string, error) {
	oidcConfig, err := authDomain.Config().OIDCConfig()
	if err != nil {
		return "", err
	}

	provider, err := a.provider(ctx, oidcConfig)
	if err != nil {
		return "", err
	}

	return a.oauth2Config(siteURL, oidcConfig, provider).AuthCodeURL(
		authtypes.NewState(siteURL, authDomain.StorableAuthDomain().ID).URL.String(),
	), nil
}

func (a *AuthN) HandleCallback(ctx context.Context, query url.Values) (*authtypes.CallbackIdentity, error) {
	if err := query.Get("error"); err != "" {
		a.settings.Logger().ErrorContext(ctx, "oidc: error while authenticating", slog.String("error", err), slog.String("error_description", query.Get("error_description")))
		return nil, errors.Newf(errors.TypeInternal, errors.CodeInternal, "oidc: error while authenticating").WithAdditional(query.Get("error_description"))
	}

	state, err := authtypes.NewStateFromString(query.Get("state"))
	if err != nil {
		return nil, errors.Newf(errors.TypeInvalidInput, authtypes.ErrCodeInvalidState, "oidc: invalid state").WithAdditional(err.Error())
	}

	authDomain, err := a.store.GetAuthDomainFromID(ctx, state.DomainID)
	if err != nil {
		return nil, err
	}

	oidcConfig, err := authDomain.Config().OIDCConfig()
	if err != nil {
		return nil, err
	}

	provider, err := a.provider(ctx, oidcConfig)
	if err != nil {
		return nil, err
	}

	ctx = oidc.ClientContext(ctx, a.httpClient.Client())

	token, err := a.oauth2Config(state.URL, oidcConfig, provider).Exchange(ctx, query.Get("code"))
	if err != nil {
		var retrieveError *oauth2.RetrieveError
		if errors.As(err, &retrieveError) {
			a.settings.Logger().ErrorContext(ctx, "oidc: failed to get token", errors.Attr(err), slog.String("error_description", retrieveError.ErrorDescription))
			return nil, errors.Newf(errors.TypeForbidden, errors.CodeForbidden, "oidc: failed to get token").WithAdditional(retrieveError.ErrorDescription)
		}

		a.settings.Logger().ErrorContext(ctx, "oidc: failed to get token", errors.Attr(err))
		return nil, errors.Newf(errors.TypeInternal, errors.CodeInternal, "oidc: failed to get token")
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		return nil, errors.New(errors.TypeInvalidInput, errors.CodeInvalidInput, "oidc: no id_token in token response")
	}

	idToken, err := provider.Verifier(&oidc.Config{ClientID: oidcConfig.ClientID}).Verify(ctx, rawIDToken)
	if err != nil {
		a.settings.Logger().ErrorContext(ctx, "oidc: failed to verify token", errors.Attr(err))
		return nil, errors.Newf(errors.TypeForbidden, errors.CodeForbidden, "oidc: failed to verify token")
	}

	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		return nil, errors.Newf(errors.TypeForbidden, errors.CodeForbidden, "oidc: missing or invalid claims").WithAdditional(err.Error())
	}

	if oidcConfig.GetUserInfo {
		userInfo, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err != nil {
			a.settings.Logger().ErrorContext(ctx, "oidc: failed to get userinfo", errors.Attr(err))
			return nil, errors.Newf(errors.TypeInternal, errors.CodeInternal, "oidc: failed to get userinfo")
		}

		// userinfo must describe the same subject as the id token (OIDC Core 5.3.2).
		if userInfo.Subject != idToken.Subject {
			return nil, errors.Newf(errors.TypeForbidden, errors.CodeForbidden, "oidc: userinfo subject does not match id token")
		}

		userInfoClaims := map[string]any{}
		if err := userInfo.Claims(&userInfoClaims); err != nil {
			return nil, errors.Newf(errors.TypeForbidden, errors.CodeForbidden, "oidc: invalid userinfo claims").WithAdditional(err.Error())
		}

		for key, value := range userInfoClaims {
			claims[key] = value
		}
	}

	mapping := oidcConfig.ClaimMapping
	rawEmail, _ := claims[mapping.Email].(string)

	email, err := valuer.NewEmail(rawEmail)
	if err != nil {
		return nil, errors.Newf(errors.TypeForbidden, errors.CodeForbidden, "oidc: missing or invalid email claim %q", mapping.Email).WithAdditional(err.Error())
	}

	if !oidcConfig.InsecureSkipEmailVerified && !isTrue(claims["email_verified"]) {
		a.settings.Logger().ErrorContext(ctx, "oidc: email is not verified", slog.String("email", email.String()))
		return nil, errors.Newf(errors.TypeForbidden, errors.CodeForbidden, "oidc: email is not verified")
	}

	// The domain is picked by the email the user typed; the IdP must return an
	// address in that same domain, or any IdP user could join this org.
	domainName := authDomain.StorableAuthDomain().Name
	if !inDomain(email.String(), domainName) {
		a.settings.Logger().ErrorContext(ctx, "oidc: email domain does not match auth domain", slog.String("expected", domainName), slog.String("email", email.String()))
		return nil, errors.Newf(errors.TypeForbidden, errors.CodeForbidden, "oidc: email domain does not match auth domain %q", domainName)
	}

	name, _ := claims[mapping.Name].(string)
	role, _ := claims[mapping.Role].(string)

	return authtypes.NewCallbackIdentity(name, email, authDomain.StorableAuthDomain().OrgID, state, stringList(claims[mapping.Groups]), role), nil
}

func (a *AuthN) ProviderInfo(ctx context.Context, authDomain *authtypes.AuthDomain) *authtypes.AuthNProviderInfo {
	return &authtypes.AuthNProviderInfo{RelayStatePath: nil}
}

// provider discovers the IdP. Issuer is the discovery URL; IssuerAlias, when set,
// is the issuer value the IdP actually puts in its metadata and tokens.
func (a *AuthN) provider(ctx context.Context, config authtypes.OIDCConfig) (*oidc.Provider, error) {
	ctx = oidc.ClientContext(ctx, a.httpClient.Client())
	if config.IssuerAlias != "" {
		ctx = oidc.InsecureIssuerURLContext(ctx, config.IssuerAlias)
	}

	provider, err := oidc.NewProvider(ctx, config.Issuer)
	if err != nil {
		a.settings.Logger().ErrorContext(ctx, "oidc: failed to discover provider", errors.Attr(err), slog.String("issuer", config.Issuer))
		return nil, errors.Newf(errors.TypeInternal, errors.CodeInternal, "oidc: failed to discover provider %q", config.Issuer).WithAdditional(err.Error())
	}

	return provider, nil
}

func (a *AuthN) oauth2Config(siteURL *url.URL, config authtypes.OIDCConfig, provider *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		Endpoint:     provider.Endpoint(),
		Scopes:       scopes,
		RedirectURL: (&url.URL{
			Scheme: siteURL.Scheme,
			Host:   siteURL.Host,
			Path:   path.Join(a.globalConfig.ExternalPath(), redirectPath),
		}).String(),
	}
}

func inDomain(email string, domain string) bool {
	_, emailDomain, _ := strings.Cut(email, "@")
	return strings.EqualFold(emailDomain, domain)
}

// isTrue accepts the boolean claim and the "true" string some IdPs send instead.
func isTrue(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true")
	}
	return false
}

// stringList accepts a JSON array of strings or a single string.
func stringList(value any) []string {
	switch v := value.(type) {
	case string:
		if v == "" {
			return nil
		}
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
