package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zegirulabs/misiva/backend/internal/config"
	"github.com/zegirulabs/misiva/backend/internal/security"
	"github.com/zegirulabs/misiva/backend/internal/store"
)

const OAuthStateCookieName = "misiva_oauth_state"

var externalOAuthHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
}

func sanitizeRelativeRedirect(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 1024 {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, `/\`) {
		return "/"
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	return trimmed
}

func appendQueryParam(relPath, key, val string) string {
	u, err := url.Parse(sanitizeRelativeRedirect(relPath))
	if err != nil {
		return "/?" + url.Values{key: []string{val}}.Encode()
	}
	q := u.Query()
	q.Set(key, val)
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *Server) setOAuthStateCookie(w http.ResponseWriter, r *http.Request, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     OAuthStateCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   s.isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearOAuthStateCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     OAuthStateCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) redirectExternalOAuthError(w http.ResponseWriter, r *http.Request, nextPath, code string) {
	target := s.publicOrigin(r) + appendQueryParam(nextPath, "auth_error", code)
	http.Redirect(w, r, target, http.StatusFound)
}

// handleExternalOAuthStart inicia el flujo Authorization Code + PKCE hacia Google, GitHub u OIDC.
func (s *Server) handleExternalOAuthStart(w http.ResponseWriter, r *http.Request) {
	providerKey := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	prov, ok := s.cfg.OAuthProviders[providerKey]
	nextPath := sanitizeRelativeRedirect(r.URL.Query().Get("next"))
	if !ok {
		if strings.Contains(r.Header.Get("Accept"), "application/json") {
			writeError(w, http.StatusNotFound, "Proveedor OAuth no configurado: "+providerKey)
			return
		}
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_provider_disabled")
		return
	}

	nonce, err := security.RandomToken(24)
	if err != nil {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_internal_error")
		return
	}
	verifier, err := security.RandomToken(36)
	if err != nil {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_internal_error")
		return
	}

	sealed, err := security.SealOAuthState(s.cfg.OAuthStateSecret, security.SignedOAuthState{
		Provider: prov.ID,
		Nonce:    nonce,
		Verifier: verifier,
		Next:     nextPath,
		Exp:      time.Now().UTC().Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_internal_error")
		return
	}

	s.setOAuthStateCookie(w, r, sealed)

	callbackURI := s.publicOrigin(r) + "/api/auth/oauth/" + prov.ID + "/callback"
	authURL, err := url.Parse(prov.AuthURL)
	if err != nil {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_internal_error")
		return
	}
	q := authURL.Query()
	q.Set("client_id", prov.ClientID)
	q.Set("redirect_uri", callbackURI)
	q.Set("response_type", "code")
	q.Set("scope", strings.Join(prov.Scopes, " "))
	q.Set("state", nonce)
	q.Set("code_challenge", security.PKCEChallengeS256(verifier))
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()

	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

// handleExternalOAuthCallback valida state + PKCE, obtiene el perfil verificado y crea la sesión en Misiva.
func (s *Server) handleExternalOAuthCallback(w http.ResponseWriter, r *http.Request) {
	providerKey := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	prov, ok := s.cfg.OAuthProviders[providerKey]
	if !ok {
		s.clearOAuthStateCookie(w, r)
		s.redirectExternalOAuthError(w, r, "/", "oauth_provider_disabled")
		return
	}

	stateCookie, err := r.Cookie(OAuthStateCookieName)
	s.clearOAuthStateCookie(w, r)
	if err != nil || strings.TrimSpace(stateCookie.Value) == "" {
		s.redirectExternalOAuthError(w, r, "/", "oauth_state_invalid")
		return
	}

	sealedState, err := security.UnsealOAuthState(s.cfg.OAuthStateSecret, stateCookie.Value)
	if err != nil || sealedState.Provider != prov.ID {
		s.redirectExternalOAuthError(w, r, "/", "oauth_state_invalid")
		return
	}
	nextPath := sanitizeRelativeRedirect(sealedState.Next)

	if r.URL.Query().Get("error") != "" {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_cancelled")
		return
	}

	queryState := strings.TrimSpace(r.URL.Query().Get("state"))
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" || queryState == "" || !security.ConstantTimeEqual(queryState, sealedState.Nonce) {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_state_invalid")
		return
	}

	rlKey := s.rateLimitKey("oauth_callback", r, prov.ID)
	allowed, rlErr := s.store.AllowAuthAttempt(r.Context(), rlKey, 20, 15*time.Minute, 15*time.Minute)
	if rlErr == nil && !allowed {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_rate_limited")
		return
	}

	callbackURI := s.publicOrigin(r) + "/api/auth/oauth/" + prov.ID + "/callback"
	accessToken, err := exchangeExternalOAuthCode(r.Context(), prov, code, callbackURI, sealedState.Verifier)
	if err != nil {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_exchange_failed")
		return
	}

	identity, err := fetchExternalOAuthIdentity(r.Context(), prov, accessToken)
	if err != nil {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_profile_failed")
		return
	}

	email := security.NormalizeEmail(identity.Email)
	if identity.Subject == "" || !validEmail(email) || !identity.EmailVerified {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_unverified_email")
		return
	}

	randomPass, err := security.RandomToken(32)
	if err != nil {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_internal_error")
		return
	}
	fallbackHash, err := security.HashPassword(randomPass)
	if err != nil {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_internal_error")
		return
	}

	user, created, err := s.store.UpsertOAuthUser(r.Context(), prov.ID, identity.Subject, email, identity.Name, fallbackHash)
	if err != nil {
		if errors.Is(err, store.ErrUserSuspended) {
			s.redirectExternalOAuthError(w, r, nextPath, "account_suspended")
			return
		}
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_internal_error")
		return
	}

	rawSession, err := security.RandomToken(32)
	if err != nil {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_internal_error")
		return
	}
	expiresAt := time.Now().UTC().Add(time.Duration(s.cfg.SessionDays) * 24 * time.Hour)
	ip := clientIP(r)
	if _, err := s.store.CreateSession(r.Context(), user.ID, security.SHA256Hex(rawSession), r.UserAgent(), ip, expiresAt); err != nil {
		s.redirectExternalOAuthError(w, r, nextPath, "oauth_internal_error")
		return
	}

	auditAction := "auth.oauth_login"
	if created {
		auditAction = "auth.oauth_register"
	}
	_ = s.store.RecordAudit(r.Context(), user.ID, auditAction, ip, "provider="+prov.ID)

	s.setSessionCookie(w, r, rawSession, expiresAt)
	http.Redirect(w, r, s.publicOrigin(r)+nextPath, http.StatusFound)
}

type externalIdentity struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
}

func exchangeExternalOAuthCode(ctx context.Context, prov config.OAuthProviderConfig, code, redirectURI, verifier string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", prov.ClientID)
	form.Set("client_secret", prov.ClientSecret)
	form.Set("code_verifier", verifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, prov.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Misiva-Go-Backend/0.2")

	resp, err := externalOAuthHTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("proveedor devolvió HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil && parsed.AccessToken != "" {
		return parsed.AccessToken, nil
	}

	// Fallback por si un proveedor responde con query-string pese a Accept: application/json
	vals, err := url.ParseQuery(string(body))
	if err == nil && vals.Get("access_token") != "" {
		return vals.Get("access_token"), nil
	}
	return "", errors.New("no se recibió access_token del proveedor OAuth")
}

func fetchExternalOAuthIdentity(ctx context.Context, prov config.OAuthProviderConfig, accessToken string) (externalIdentity, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, prov.UserInfoURL, nil)
	if err != nil {
		return externalIdentity{}, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Misiva-Go-Backend/0.2")

	resp, err := externalOAuthHTTPClient.Do(req)
	if err != nil {
		return externalIdentity{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return externalIdentity{}, fmt.Errorf("userinfo devolvió HTTP %d", resp.StatusCode)
	}

	rawBytes, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return externalIdentity{}, err
	}

	if prov.ID == "github" {
		return parseGitHubIdentity(ctx, prov, accessToken, rawBytes)
	}
	return parseOIDCIdentity(rawBytes)
}

func parseOIDCIdentity(rawBytes []byte) (externalIdentity, error) {
	var data map[string]any
	dec := json.NewDecoder(strings.NewReader(string(rawBytes)))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil {
		return externalIdentity{}, err
	}

	sub := stringifyJSONField(data["sub"])
	if sub == "" {
		sub = stringifyJSONField(data["id"])
	}
	email := strings.TrimSpace(stringifyJSONField(data["email"]))
	name := strings.TrimSpace(stringifyJSONField(data["name"]))
	if name == "" {
		name = strings.TrimSpace(stringifyJSONField(data["preferred_username"]))
	}

	verified := true
	if rawVer, exists := data["email_verified"]; exists && rawVer != nil {
		switch v := rawVer.(type) {
		case bool:
			verified = v
		case string:
			verified = strings.EqualFold(v, "true") || v == "1"
		default:
			verified = false
		}
	}

	return externalIdentity{
		Subject:       sub,
		Email:         email,
		EmailVerified: verified,
		Name:          name,
	}, nil
}

func parseGitHubIdentity(ctx context.Context, prov config.OAuthProviderConfig, accessToken string, rawBytes []byte) (externalIdentity, error) {
	var data map[string]any
	dec := json.NewDecoder(strings.NewReader(string(rawBytes)))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil {
		return externalIdentity{}, err
	}

	id := stringifyJSONField(data["id"])
	name := strings.TrimSpace(stringifyJSONField(data["name"]))
	if name == "" {
		name = strings.TrimSpace(stringifyJSONField(data["login"]))
	}

	// En GitHub siempre consultamos /user/emails para garantizar que el correo esté verificado
	// y soportar cuentas con correo privado ("email": null en /user).
	emailsURL := strings.TrimRight(prov.UserInfoURL, "/") + "/emails"
	email, verified := fetchGitHubVerifiedEmail(ctx, emailsURL, accessToken)
	if email == "" {
		fallbackEmail := strings.TrimSpace(stringifyJSONField(data["email"]))
		if fallbackEmail != "" {
			email = fallbackEmail
			verified = true
		}
	}

	return externalIdentity{
		Subject:       id,
		Email:         email,
		EmailVerified: verified,
		Name:          name,
	}, nil
}

func fetchGitHubVerifiedEmail(ctx context.Context, emailsURL, accessToken string) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, emailsURL, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Misiva-Go-Backend/0.2")

	resp, err := externalOAuthHTTPClient.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", false
	}

	var list []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return "", false
	}
	for _, item := range list {
		if item.Primary && item.Verified && item.Email != "" {
			return item.Email, true
		}
	}
	for _, item := range list {
		if item.Verified && item.Email != "" {
			return item.Email, true
		}
	}
	return "", false
}

func stringifyJSONField(v any) string {
	switch val := v.(type) {
	case nil:
		return ""
	case string:
		return val
	case json.Number:
		return val.String()
	case float64:
		return fmt.Sprintf("%.0f", val)
	default:
		return fmt.Sprint(val)
	}
}
