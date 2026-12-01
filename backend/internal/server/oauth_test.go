package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zegirulabs/misiva/backend/internal/config"
	"github.com/zegirulabs/misiva/backend/internal/security"
	"github.com/zegirulabs/misiva/backend/internal/store"
)

func doForm(t *testing.T, targetURL string, form url.Values, headers map[string]string) (*http.Response, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, targetURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("crear form request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("ejecutar form request: %v", err)
	}
	defer res.Body.Close()
	var parsed map[string]any
	_ = json.NewDecoder(res.Body).Decode(&parsed)
	return res, parsed
}

func TestOAuth21MCPFlowEndToEnd(t *testing.T) {
	st, err := store.Open(context.Background(), "sqlite", "", ":memory:")
	if err != nil {
		t.Fatalf("abrir sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.Config{
		Host:                       "127.0.0.1",
		Port:                       "0",
		DBDriver:                   "sqlite",
		SQLitePath:                 ":memory:",
		AllowedOrigins:             []string{"http://localhost:3000"},
		SessionDays:                30,
		OAuthStateSecret:           []byte("0123456789abcdef0123456789abcdef"),
		OAuthAccessTokenTTLSeconds: 3600,
		OAuthRefreshTokenDays:      30,
	}
	srv := New(cfg, st)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// 1. Verificar Discovery RFC 9728, RFC 8414 y alias OIDC (/.well-known/openid-configuration)
	res, prMeta := doJSON(t, http.MethodGet, ts.URL+"/.well-known/oauth-protected-resource/mcp", nil, map[string]string{
		"Origin": "http://inspector.local",
	})
	if res.StatusCode != http.StatusOK || prMeta["resource"] != ts.URL+"/mcp" {
		t.Fatalf("protected-resource inesperado: %d %v", res.StatusCode, prMeta)
	}
	if res.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("se esperaba CORS * en /.well-known/oauth-protected-resource: %s", res.Header.Get("Access-Control-Allow-Origin"))
	}

	res, asMeta := doJSON(t, http.MethodGet, ts.URL+"/.well-known/oauth-authorization-server", nil, nil)
	if res.StatusCode != http.StatusOK || asMeta["token_endpoint"] != ts.URL+"/api/oauth/token" || asMeta["client_id_metadata_document_supported"] != true {
		t.Fatalf("authorization-server inesperado: %d %v", res.StatusCode, asMeta)
	}

	res, oidcMeta := doJSON(t, http.MethodGet, ts.URL+"/.well-known/openid-configuration", nil, map[string]string{
		"Origin": "https://chatgpt.com",
	})
	if res.StatusCode != http.StatusOK || oidcMeta["authorization_endpoint"] != ts.URL+"/oauth/authorize" || res.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("openid-configuration inesperado: %d %v", res.StatusCode, oidcMeta)
	}

	// 2. Registrar usuario en Misiva para aprobar el consentimiento
	res, regUser := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/register", map[string]any{
		"name":     "Leonardo MCP",
		"email":    "leo@misiva.app",
		"password": "SuperPasswordSegura123!",
	}, nil)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("registro usuario falló: %d %v", res.StatusCode, regUser)
	}
	sessionToken := regUser["sessionToken"].(string)
	sessionHeaders := map[string]string{"Authorization": "Bearer " + sessionToken}

	// 3. Rechazar redirect_uri peligrosa en Dynamic Client Registration (javascript: y http externo)
	res, badDCR := doJSON(t, http.MethodPost, ts.URL+"/api/v1/oauth/register", map[string]any{
		"client_name":   "Malicious Client",
		"redirect_uris": []string{"http://evil.example.com/callback"},
	}, nil)
	if res.StatusCode != http.StatusBadRequest || badDCR["error"] != "invalid_redirect_uri" {
		t.Fatalf("debía rechazar http no-loopback: %d %v", res.StatusCode, badDCR)
	}

	// 4. Dynamic Client Registration válido (incluyendo grant_types extra como jwt-bearer estilo Claude)
	redirectURI := "http://127.0.0.1:54321/oauth/callback"
	res, dcr := doJSON(t, http.MethodPost, ts.URL+"/api/v1/oauth/register", map[string]any{
		"client_name":                "Claude Desktop",
		"redirect_uris":              []string{redirectURI, "cursor://anysphere.cursor-mcp/oauth"},
		"grant_types":                []string{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	}, nil)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("DCR válido falló: %d %v", res.StatusCode, dcr)
	}
	clientID := dcr["client_id"].(string)

	// 5. Generar PKCE S256 y consultar GET /api/v1/oauth/authorize
	verifier, _ := security.RandomToken(36)
	challenge := security.PKCEChallengeS256(verifier)

	authQuery := url.Values{
		"response_type":         []string{"code"},
		"client_id":             []string{clientID},
		"redirect_uri":          []string{redirectURI},
		"code_challenge":        []string{challenge},
		"code_challenge_method": []string{"S256"},
		"scope":                 []string{"projects:read projects:write"},
		"state":                 []string{"xyz-state-999"},
	}
	res, authInfo := doJSON(t, http.MethodGet, ts.URL+"/api/v1/oauth/authorize?"+authQuery.Encode(), nil, map[string]string{
		"Accept":        "application/json",
		"Authorization": "Bearer " + sessionToken,
	})
	if res.StatusCode != http.StatusOK || authInfo["authenticated"] != true {
		t.Fatalf("GET authorize falló: %d %v", res.StatusCode, authInfo)
	}

	// 6. Aprobar consentimiento en POST /api/v1/oauth/authorize
	res, consent := doJSON(t, http.MethodPost, ts.URL+"/api/v1/oauth/authorize", map[string]any{
		"clientId":            clientID,
		"redirectUri":         redirectURI,
		"state":               "xyz-state-999",
		"codeChallenge":       challenge,
		"codeChallengeMethod": "S256",
		"scopes":              []string{"projects:read", "projects:write"},
		"approve":             true,
	}, sessionHeaders)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("POST authorize falló: %d %v", res.StatusCode, consent)
	}
	redirectTo := consent["redirectTo"].(string)
	parsedRedir, err := url.Parse(redirectTo)
	if err != nil {
		t.Fatalf("redirectTo inválido: %v", err)
	}
	authCode := parsedRedir.Query().Get("code")
	if authCode == "" || parsedRedir.Query().Get("state") != "xyz-state-999" {
		t.Fatalf("faltan code o state en redirectTo: %s", redirectTo)
	}

	// 7. Intercambiar código con code_verifier incorrecto -> debe fallar (invalid_grant) y consumir el código de un solo uso
	wrongVerifier, _ := security.RandomToken(36)
	res, badTok := doForm(t, ts.URL+"/api/v1/oauth/token", url.Values{
		"grant_type":    []string{"authorization_code"},
		"code":          []string{authCode},
		"redirect_uri":  []string{redirectURI},
		"client_id":     []string{clientID},
		"code_verifier": []string{wrongVerifier},
	}, nil)
	if res.StatusCode != http.StatusBadRequest || badTok["error"] != "invalid_grant" {
		t.Fatalf("debía fallar PKCE incorrecto: %d %v", res.StatusCode, badTok)
	}

	// Emitir un segundo código legítimo y canjearlo con el code_verifier correcto
	_, consent2 := doJSON(t, http.MethodPost, ts.URL+"/api/v1/oauth/authorize", map[string]any{
		"clientId":            clientID,
		"redirectUri":         redirectURI,
		"state":               "ok-2",
		"codeChallenge":       challenge,
		"codeChallengeMethod": "S256",
		"scopes":              []string{"projects:read", "projects:write"},
		"approve":             true,
	}, sessionHeaders)
	parsedRedir2, _ := url.Parse(consent2["redirectTo"].(string))
	validCode := parsedRedir2.Query().Get("code")

	res, tokResp := doForm(t, ts.URL+"/api/v1/oauth/token", url.Values{
		"grant_type":    []string{"authorization_code"},
		"code":          []string{validCode},
		"redirect_uri":  []string{redirectURI},
		"client_id":     []string{clientID},
		"code_verifier": []string{verifier},
	}, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("intercambio OAuth token falló: %d %v", res.StatusCode, tokResp)
	}
	accessToken := tokResp["access_token"].(string)
	refreshToken := tokResp["refresh_token"].(string)
	if !strings.HasPrefix(accessToken, "misiva_mcp_") || !strings.HasPrefix(refreshToken, "misiva_rt_") {
		t.Fatalf("prefijos inesperados en tokens: %s / %s", accessToken, refreshToken)
	}

	// Reutilizar el mismo authorization_code (replay attack) debe fallar
	res, replayResp := doForm(t, ts.URL+"/api/v1/oauth/token", url.Values{
		"grant_type":    []string{"authorization_code"},
		"code":          []string{validCode},
		"redirect_uri":  []string{redirectURI},
		"client_id":     []string{clientID},
		"code_verifier": []string{verifier},
	}, nil)
	if res.StatusCode != http.StatusBadRequest || replayResp["error"] != "invalid_grant" {
		t.Fatalf("replay de authorization_code debía fallar: %d %v", res.StatusCode, replayResp)
	}

	// 8. Verificar introspección MCP (/api/v1/mcp/verify) con el access_token OAuth 2.1
	res, verified := doJSON(t, http.MethodPost, ts.URL+"/api/v1/mcp/verify", nil, map[string]string{
		"Authorization": "Bearer " + accessToken,
	})
	if res.StatusCode != http.StatusOK || verified["valid"] != true || verified["clientId"] != clientID {
		t.Fatalf("mcp/verify con token OAuth falló: %d %v", res.StatusCode, verified)
	}

	// 9. Rotar refresh_token (debe invalidar el access_token y refresh_token anteriores)
	res, rotated := doForm(t, ts.URL+"/api/v1/oauth/token", url.Values{
		"grant_type":    []string{"refresh_token"},
		"refresh_token": []string{refreshToken},
		"client_id":     []string{clientID},
	}, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("rotación refresh_token falló: %d %v", res.StatusCode, rotated)
	}
	newAccess := rotated["access_token"].(string)
	newRefresh := rotated["refresh_token"].(string)
	if newAccess == accessToken || newRefresh == refreshToken {
		t.Fatal("la rotación debió emitir tokens completamente nuevos")
	}

	// El access_token anterior debe quedar revocado tras la rotación
	res, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/mcp/verify", nil, map[string]string{
		"Authorization": "Bearer " + accessToken,
	})
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("el access_token anterior debía quedar inválido tras rotar, status=%d", res.StatusCode)
	}

	// El nuevo access_token funciona en endpoints protegidos
	res, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/projects", nil, map[string]string{
		"Authorization": "Bearer " + newAccess,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("el nuevo access_token debía poder leer proyectos, status=%d", res.StatusCode)
	}

	// 10. Revocar con RFC 7009 (/api/v1/oauth/revoke) usando el refresh_token
	res, _ = doForm(t, ts.URL+"/api/v1/oauth/revoke", url.Values{
		"token":     []string{newRefresh},
		"client_id": []string{clientID},
	}, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("revoke falló: %d", res.StatusCode)
	}
	res, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/mcp/verify", nil, map[string]string{
		"Authorization": "Bearer " + newAccess,
	})
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tras revocar refresh_token, el access_token asociado debía quedar revocado, status=%d", res.StatusCode)
	}
}

func TestOAuth21ClientMetadataDocumentFlow(t *testing.T) {
	// Simula un cliente MCP moderno (ej. VS Code / Claude 2025-11-25+) que usa una URL HTTPS como client_id sin DCR previo.
	var cimdURL string
	cimdServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth/client-metadata.json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":                  cimdURL,
			"client_name":                "VS Code Copilot MCP",
			"client_uri":                 "https://code.visualstudio.com",
			"redirect_uris":              []string{"vscode://vscode.mcp/oauth/callback", "http://127.0.0.1:33418/"},
			"token_endpoint_auth_method": "none",
		})
	}))
	t.Cleanup(cimdServer.Close)
	cimdURL = cimdServer.URL + "/oauth/client-metadata.json"

	st, err := store.Open(context.Background(), "sqlite", "", ":memory:")
	if err != nil {
		t.Fatalf("abrir sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	srv := New(config.Config{
		Host:                       "127.0.0.1",
		Port:                       "0",
		DBDriver:                   "sqlite",
		SQLitePath:                 ":memory:",
		SessionDays:                30,
		OAuthStateSecret:           []byte("0123456789abcdef0123456789abcdef"),
		OAuthAccessTokenTTLSeconds: 3600,
		OAuthRefreshTokenDays:      30,
	}, st)
	srv.cimdHTTPClient = cimdServer.Client()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	_, regUser := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/register", map[string]any{
		"name":     "Usuario CIMD",
		"email":    "cimd@misiva.app",
		"password": "SuperPasswordSegura123!",
	}, nil)
	sessionToken := regUser["sessionToken"].(string)

	verifier, _ := security.RandomToken(36)
	challenge := security.PKCEChallengeS256(verifier)

	// RFC 8252 §7.3: el cliente nativo abre un puerto efímero loopback (59123) distinto del 33418 registrado en su CIMD.
	ephemeralLoopback := "http://127.0.0.1:59123/"
	res, consent := doJSON(t, http.MethodPost, ts.URL+"/api/v1/oauth/authorize", map[string]any{
		"clientId":            cimdURL,
		"redirectUri":         ephemeralLoopback,
		"state":               "cimd-state",
		"codeChallenge":       challenge,
		"codeChallengeMethod": "S256",
		"scopes":              []string{"projects:read"},
		"approve":             true,
	}, map[string]string{"Authorization": "Bearer " + sessionToken})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("consentimiento con CIMD + puerto efímero loopback falló: %d %v", res.StatusCode, consent)
	}
	parsedRedir, _ := url.Parse(consent["redirectTo"].(string))
	code := parsedRedir.Query().Get("code")

	res, tok := doForm(t, ts.URL+"/api/v1/oauth/token", url.Values{
		"grant_type":    []string{"authorization_code"},
		"code":          []string{code},
		"redirect_uri":  []string{ephemeralLoopback},
		"client_id":     []string{cimdURL},
		"code_verifier": []string{verifier},
	}, nil)
	if res.StatusCode != http.StatusOK || tok["access_token"] == nil {
		t.Fatalf("intercambio token CIMD falló: %d %v", res.StatusCode, tok)
	}
}

func TestWellKnownCIMDFallbackAndIPv4Ordering(t *testing.T) {
	// 1. Verificar que orderIPv4First coloca IPv4 antes de IPv6 (crítico en contenedores Docker sin ruta IPv6)
	ordered := orderIPv4First([]net.IPAddr{
		{IP: net.ParseIP("2606:4700::6810:850a")},
		{IP: net.ParseIP("160.79.104.10")},
	})
	if len(ordered) != 2 || ordered[0].String() != "160.79.104.10" {
		t.Fatalf("orderIPv4First debía priorizar IPv4 sobre IPv6: %v", ordered)
	}

	// 2. Simular bloqueo Cloudflare 403 desde IP de VPS al consultar el CIMD oficial de Claude.ai
	blockedClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusForbidden)
			return rec.Result(), nil
		}),
	}

	st, err := store.Open(context.Background(), "sqlite", "", ":memory:")
	if err != nil {
		t.Fatalf("abrir sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	srv := New(config.Config{
		Host:                       "127.0.0.1",
		Port:                       "0",
		DBDriver:                   "sqlite",
		SQLitePath:                 ":memory:",
		AppOrigin:                  "http://misiva.ejemplo.com",
		SessionDays:                30,
		OAuthStateSecret:           []byte("0123456789abcdef0123456789abcdef"),
		OAuthAccessTokenTTLSeconds: 3600,
		OAuthRefreshTokenDays:      30,
		StaticOAuthClientID:        "static_chatgpt_client",
		StaticOAuthClientSecret:    "static_secret_123",
	}, st)
	srv.cimdHTTPClient = blockedClient
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// 3. Verificar promoción automática de http:// -> https:// cuando llega tras Cloudflare / Proxy HTTPS
	res, meta := doJSON(t, http.MethodGet, ts.URL+"/.well-known/oauth-authorization-server", nil, map[string]string{
		"Cf-Visitor": `{"scheme":"https"}`,
	})
	if res.StatusCode != http.StatusOK || meta["issuer"] != "https://misiva.ejemplo.com" {
		t.Fatalf("publicOrigin debía promover http:// a https:// tras Cf-Visitor HTTPS: %v", meta)
	}

	// 4. Verificar que Claude.ai CIMD autoriza correctamente usando el respaldo verificado integrado pese al 403 saliente
	verifier, _ := security.RandomToken(36)
	challenge := security.PKCEChallengeS256(verifier)
	q := url.Values{
		"response_type":         []string{"code"},
		"client_id":             []string{"https://claude.ai/oauth/mcp-oauth-client-metadata"},
		"redirect_uri":          []string{"https://claude.ai/api/mcp/auth_callback"},
		"code_challenge":        []string{challenge},
		"code_challenge_method": []string{"S256"},
	}
	res, authInfo := doJSON(t, http.MethodGet, ts.URL+"/api/v1/oauth/authorize?"+q.Encode(), nil, map[string]string{
		"Accept": "application/json",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("Claude CIMD debía resolverse con respaldo verificado ante 403 saliente: %d %v", res.StatusCode, authInfo)
	}

	// 5. Verificar que MCP_OAUTH_CLIENT_ID preconfigurado en .env también funciona
	qStatic := url.Values{
		"response_type":         []string{"code"},
		"client_id":             []string{"static_chatgpt_client"},
		"redirect_uri":          []string{"https://chatgpt.com/connector_platform_oauth_redirect"},
		"code_challenge":        []string{challenge},
		"code_challenge_method": []string{"S256"},
	}
	res, staticInfo := doJSON(t, http.MethodGet, ts.URL+"/api/v1/oauth/authorize?"+qStatic.Encode(), nil, map[string]string{
		"Accept": "application/json",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("MCP_OAUTH_CLIENT_ID preconfigurado falló: %d %v", res.StatusCode, staticInfo)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestExternalGitHubOAuthLoginAndAccountLinking(t *testing.T) {
	// Servidor mock simulando GitHub OAuth (/token, /user con email privado null, y /user/emails)
	mockGitHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login/oauth/access_token":
			_ = r.ParseForm()
			if r.PostFormValue("code") != "gh-code-ok" || r.PostFormValue("code_verifier") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"gho_mock_token_123","token_type":"bearer"}`))
		case "/user":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":998877,"login":"leoramirez","name":"Leonardo GitHub","email":null}`))
		case "/user/emails":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"email":"secundario@test.com","primary":false,"verified":true},{"email":"leo@zegirulabs.com","primary":true,"verified":true}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(mockGitHub.Close)

	st, err := store.Open(context.Background(), "sqlite", "", ":memory:")
	if err != nil {
		t.Fatalf("abrir sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.Config{
		Host:             "127.0.0.1",
		Port:             "0",
		DBDriver:         "sqlite",
		SQLitePath:       ":memory:",
		SessionDays:      30,
		OAuthStateSecret: []byte("abcdef0123456789abcdef0123456789"),
		OAuthProviders: map[string]config.OAuthProviderConfig{
			"github": {
				ID:           "github",
				Name:         "GitHub",
				ClientID:     "gh_client_id",
				ClientSecret: "gh_client_secret",
				AuthURL:      mockGitHub.URL + "/login/oauth/authorize",
				TokenURL:     mockGitHub.URL + "/login/oauth/access_token",
				UserInfoURL:  mockGitHub.URL + "/user",
				Scopes:       []string{"read:user", "user:email"},
			},
		},
	}
	srv := New(cfg, st)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	noRedirectClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Iniciar login con ?next=/oauth/authorize?client_id=mcp_123
	startRes, err := noRedirectClient.Get(ts.URL + "/api/v1/auth/oauth/github?next=" + url.QueryEscape("/oauth/authorize?client_id=mcp_123"))
	if err != nil {
		t.Fatalf("GET oauth/github falló: %v", err)
	}
	defer startRes.Body.Close()
	if startRes.StatusCode != http.StatusFound {
		t.Fatalf("esperado 302 en start, recibido %d", startRes.StatusCode)
	}

	var stateCookie *http.Cookie
	for _, c := range startRes.Cookies() {
		if c.Name == OAuthStateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("no se emitió cookie misiva_oauth_state")
	}

	loc, _ := url.Parse(startRes.Header.Get("Location"))
	nonce := loc.Query().Get("state")
	if nonce == "" || loc.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("redirección a GitHub incompleta: %s", startRes.Header.Get("Location"))
	}

	// 2. Simular callback exitoso de GitHub
	cbReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/oauth/github/callback?code=gh-code-ok&state="+url.QueryEscape(nonce), nil)
	cbReq.AddCookie(stateCookie)
	cbRes, err := noRedirectClient.Do(cbReq)
	if err != nil {
		t.Fatalf("GET callback falló: %v", err)
	}
	defer cbRes.Body.Close()
	if cbRes.StatusCode != http.StatusFound {
		t.Fatalf("esperado 302 en callback, recibido %d", cbRes.StatusCode)
	}
	if cbRes.Header.Get("Location") != ts.URL+"/oauth/authorize?client_id=mcp_123" {
		t.Fatalf("redirección post-login inesperada: %s", cbRes.Header.Get("Location"))
	}

	var sessCookie *http.Cookie
	for _, c := range cbRes.Cookies() {
		if c.Name == SessionCookieName && c.Value != "" {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("el callback OAuth no emitió cookie de sesión misiva_session")
	}

	// 3. Verificar sesión activa y que el primer usuario creado por OAuth recibió rol admin
	sessReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/session", nil)
	sessReq.AddCookie(sessCookie)
	sessRes, err := http.DefaultClient.Do(sessReq)
	if err != nil {
		t.Fatalf("GET session falló: %v", err)
	}
	defer sessRes.Body.Close()
	var sessPayload map[string]any
	_ = json.NewDecoder(sessRes.Body).Decode(&sessPayload)
	if sessPayload["authenticated"] != true {
		t.Fatalf("sesión debería estar autenticada: %v", sessPayload)
	}
	u := sessPayload["user"].(map[string]any)
	if u["email"] != "leo@zegirulabs.com" || u["role"] != "admin" {
		t.Fatalf("usuario OAuth inesperado: %v", u)
	}
}
