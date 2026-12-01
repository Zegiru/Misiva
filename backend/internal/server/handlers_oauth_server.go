package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zegirulabs/misiva/backend/internal/security"
	"github.com/zegirulabs/misiva/backend/internal/store"
)

const maxOAuthRedirectURIs = 25

// defaultManualOAuthRedirectURIs reúne las URIs de callback estándar de los conectores IA más usados
// cuando un administrador configura MCP_OAUTH_CLIENT_ID sin especificar MCP_OAUTH_REDIRECT_URIS.
var defaultManualOAuthRedirectURIs = []string{
	"https://chatgpt.com/connector_platform_oauth_redirect",
	"https://platform.openai.com/apps-manage/oauth",
	"https://claude.ai/api/mcp/auth_callback",
	"https://claude.com/api/mcp/auth_callback",
	"cursor://anysphere.cursor-mcp/oauth/callback",
	"https://vscode.dev/redirect",
	"https://insiders.vscode.dev/redirect",
	"http://127.0.0.1/callback",
	"http://127.0.0.1/",
	"http://localhost/callback",
	"http://localhost/",
	"https://oauth.pstmn.io/v1/callback",
}

// wellKnownCIMDClients actúa como respaldo verificado cuando el contenedor corre en un VPS
// cuya IP de datacenter recibe bloqueo antibot (ej. Cloudflare 403) o restricción de salida al consultar
// documentos oficiales conocidos de Client ID Metadata (MCP 2025-11-25+).
var wellKnownCIMDClients = map[string]store.OAuthClient{
	"https://claude.ai/oauth/mcp-oauth-client-metadata": {
		ClientID:                "https://claude.ai/oauth/mcp-oauth-client-metadata",
		ClientName:              "Claude",
		ClientURI:               "https://claude.ai",
		RedirectURIs:            []string{"https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethod: "none",
	},
	"https://claude.com/oauth/mcp-oauth-client-metadata": {
		ClientID:                "https://claude.com/oauth/mcp-oauth-client-metadata",
		ClientName:              "Claude",
		ClientURI:               "https://claude.com",
		RedirectURIs:            []string{"https://claude.com/api/mcp/auth_callback", "https://claude.ai/api/mcp/auth_callback"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethod: "none",
	},
	"https://vscode.dev/oauth/client-metadata.json": {
		ClientID:                "https://vscode.dev/oauth/client-metadata.json",
		ClientName:              "Visual Studio Code",
		ClientURI:               "https://vscode.dev/product",
		RedirectURIs:            []string{"http://127.0.0.1:33418/", "https://vscode.dev/redirect"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethod: "none",
	},
	"https://insiders.vscode.dev/oauth/client-metadata.json": {
		ClientID:                "https://insiders.vscode.dev/oauth/client-metadata.json",
		ClientName:              "Visual Studio Code - Insiders",
		ClientURI:               "https://insiders.vscode.dev",
		RedirectURIs:            []string{"http://127.0.0.1:33418/", "https://insiders.vscode.dev/redirect", "https://vscode.dev/redirect"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethod: "none",
	},
}

func isLoopbackHostname(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// publicOrigin resuelve el origen público canónico de Misiva (ej. https://studio.tudominio.com).
func (s *Server) publicOrigin(r *http.Request) string {
	isHTTPS := requestArrivedOverHTTPS(r)

	if s.cfg.AppOrigin != "" {
		configured := strings.TrimRight(s.cfg.AppOrigin, "/")
		// Si la plataforma inyectó http://dominio.com pero el proxy inverso / Cloudflare sirve HTTPS,
		// promovemos automáticamente a https:// para evitar redirecciones 301 que rompen POST OAuth DCR/token.
		if isHTTPS && strings.HasPrefix(strings.ToLower(configured), "http://") {
			if u, err := url.Parse(configured); err == nil && !isLoopbackHostname(u.Hostname()) {
				return "https://" + u.Host
			}
		}
		return configured
	}

	proto := firstForwardedValue(r.Header.Get("X-Forwarded-Proto"))
	if isHTTPS {
		proto = "https"
	} else if proto == "" {
		proto = "http"
	}

	host := firstForwardedValue(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	if host == "" {
		host = s.cfg.Addr()
	}
	return proto + "://" + strings.TrimRight(host, "/")
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	payload := map[string]string{"error": code}
	if description != "" {
		payload["error_description"] = description
	}
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, status, payload)
}

// isPublicOAuthCORSPath identifica los endpoints públicos OAuth 2.1 / OIDC que clientes MCP
// basados en navegador (Claude.ai, ChatGPT, MCP Inspector, Open WebUI) consultan cross-origin.
func isPublicOAuthCORSPath(path string) bool {
	if strings.HasPrefix(path, "/.well-known/oauth-") || strings.HasPrefix(path, "/.well-known/openid-configuration") {
		return true
	}
	switch path {
	case "/api/v1/oauth/metadata",
		"/api/v1/oauth/protected-resource",
		"/api/v1/oauth/register",
		"/api/v1/oauth/token",
		"/api/v1/oauth/revoke":
		return true
	default:
		return false
	}
}

// ---------------------------------------------------------------------------
// Discovery Metadata: RFC 9728 (Protected Resource), RFC 8414 & OIDC Discovery
// ---------------------------------------------------------------------------

// handleOAuthProtectedResource sirve RFC 9728 OAuth 2.0 Protected Resource Metadata para /mcp.
func (s *Server) handleOAuthProtectedResource(w http.ResponseWriter, r *http.Request) {
	origin := s.publicOrigin(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 origin + "/mcp",
		"resource_name":            "Misiva Mailing Studio MCP",
		"authorization_servers":    []string{origin},
		"scopes_supported":         store.AllValidScopes,
		"bearer_methods_supported": []string{"header"},
		"resource_documentation":   origin,
	})
}

// handleOAuthAuthorizationServer sirve RFC 8414 OAuth 2.0 / 2.1 Authorization Server Metadata
// (y el alias /.well-known/openid-configuration usado por ChatGPT Connectors y Copilot Studio).
func (s *Server) handleOAuthAuthorizationServer(w http.ResponseWriter, r *http.Request) {
	origin := s.publicOrigin(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         origin,
		"authorization_endpoint":                         origin + "/oauth/authorize",
		"token_endpoint":                                 origin + "/api/oauth/token",
		"registration_endpoint":                          origin + "/api/oauth/register",
		"revocation_endpoint":                            origin + "/api/oauth/revoke",
		"scopes_supported":                               store.AllValidScopes,
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported":          []string{"none", "client_secret_post", "client_secret_basic"},
		"revocation_endpoint_auth_methods_supported":     []string{"none", "client_secret_post", "client_secret_basic"},
		"code_challenge_methods_supported":               []string{"S256"},
		"client_id_metadata_document_supported":          true,
		"authorization_response_iss_parameter_supported": true,
		"service_documentation":                          origin,
	})
}

// ---------------------------------------------------------------------------
// Dynamic Client Registration (RFC 7591) & Client ID Metadata Documents (CIMD)
// ---------------------------------------------------------------------------

func validateOAuthRedirectURI(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 512 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Fragment != "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "javascript", "data", "vbscript", "file", "blob":
		return false
	case "https":
		return u.Host != ""
	case "http":
		// RFC 8252 §7.3: HTTP sin TLS solo está permitido en interfaces loopback locales.
		return isLoopbackHostname(u.Hostname())
	default:
		// RFC 8252 §7.1: Esquemas nativos personalizados para clientes de escritorio/IDE (ej. cursor://, claude://, vscode://).
		first := scheme[0]
		if first < 'a' || first > 'z' {
			return false
		}
		for i := 1; i < len(scheme); i++ {
			c := scheme[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'
			if !ok {
				return false
			}
		}
		return u.Host != "" || u.Path != "" || u.Opaque != ""
	}
}

// matchesRegisteredRedirectURI verifica coincidencia exacta o coincidencia loopback con puerto efímero
// según RFC 8252 §7.3 (requerido por OAuth 2.1 y clientes MCP nativos como VS Code, Claude Code y Cursor CLI).
func matchesRegisteredRedirectURI(registered []string, requested string) bool {
	requested = strings.TrimSpace(requested)
	if requested == "" {
		return false
	}
	if containsExactString(registered, requested) {
		return true
	}

	reqURL, err := url.Parse(requested)
	if err != nil || !strings.EqualFold(reqURL.Scheme, "http") || reqURL.Fragment != "" || !isLoopbackHostname(reqURL.Hostname()) {
		return false
	}
	reqHost := strings.ToLower(reqURL.Hostname())
	reqPath := reqURL.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}

	for _, regRaw := range registered {
		regURL, err := url.Parse(strings.TrimSpace(regRaw))
		if err != nil || !strings.EqualFold(regURL.Scheme, "http") {
			continue
		}
		if strings.ToLower(regURL.Hostname()) != reqHost {
			continue
		}
		regPath := regURL.EscapedPath()
		if regPath == "" {
			regPath = "/"
		}
		if regPath == reqPath && regURL.RawQuery == reqURL.RawQuery {
			return true
		}
	}
	return false
}

func validOptionalHTTPURL(raw string) bool {
	if raw == "" {
		return true
	}
	if len(raw) > 512 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	sc := strings.ToLower(u.Scheme)
	return sc == "https" || sc == "http"
}

func isPublicGlobalIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	return true
}

// orderIPv4First ordena direcciones IP priorizando IPv4 sobre IPv6.
// En contenedores Docker/Coolify sin enrutamiento IPv6 saliente, marcar primero un registro AAAA falla con
// "network is unreachable" si no se prioriza IPv4 ni se prueban las demás IPs resueltas.
func orderIPv4First(ips []net.IPAddr) []net.IP {
	ordered := make([]net.IP, 0, len(ips))
	for _, item := range ips {
		if item.IP.To4() != nil {
			ordered = append(ordered, item.IP)
		}
	}
	for _, item := range ips {
		if item.IP.To4() == nil {
			ordered = append(ordered, item.IP)
		}
	}
	return ordered
}

func newSafeCIMDHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	transport := &http.Transport{
		TLSHandshakeTimeout: 4 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, errors.New("no se pudo resolver el host del documento client_id")
			}
			for _, ipAddr := range ips {
				if !isPublicGlobalIP(ipAddr.IP) {
					return nil, errors.New("dirección IP privada o local no permitida para client_id metadata")
				}
			}
			ordered := orderIPv4First(ips)
			var lastErr error
			for _, ip := range ordered {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   6 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 {
				return errors.New("demasiadas redirecciones al consultar client_id metadata")
			}
			if !isValidCIMDURL(req.URL.String()) {
				return errors.New("redirección hacia URL no permitida para client_id metadata")
			}
			return nil
		},
	}
}

func isValidCIMDURL(raw string) bool {
	if len(raw) == 0 || len(raw) > 512 || !strings.HasPrefix(strings.ToLower(raw), "https://") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	// draft-ietf-oauth-client-id-metadata-document exige un componente de ruta no vacío distinto de "/".
	return u.Path != "" && u.Path != "/"
}

// resolveOAuthClient busca un cliente registrado en BD o descubre automáticamente un Client ID Metadata Document HTTPS (MCP 2025-11-25+).
func (s *Server) resolveOAuthClient(ctx context.Context, clientID string) (store.OAuthClient, error) {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return store.OAuthClient{}, store.ErrNotFound
	}

	existing, err := s.store.GetOAuthClient(ctx, clientID)
	if err == nil {
		// Si es un documento CIMD cacheado hace menos de 1 hora (o un cliente DCR/estático normal), devolverlo directamente.
		if !isValidCIMDURL(clientID) || time.Since(existing.CreatedAt) < time.Hour {
			return existing, nil
		}
	}

	if !isValidCIMDURL(clientID) {
		if err != nil {
			log.Printf("[misiva-go] cliente OAuth no registrado: client_id=%q", clientID)
			return store.OAuthClient{}, err
		}
		return existing, nil
	}

	fallbackOrExisting := func(reason string) (store.OAuthClient, error) {
		if existing.ClientID != "" {
			return existing, nil
		}
		if known, ok := wellKnownCIMDClients[clientID]; ok {
			log.Printf("[misiva-go] usando metadatos CIMD verificados integrados para %s (%s)", clientID, reason)
			return s.store.UpsertOAuthClient(ctx, known)
		}
		log.Printf("[misiva-go] fallo al resolver CIMD %q: %s", clientID, reason)
		return store.OAuthClient{}, store.ErrNotFound
	}

	httpClient := s.cimdHTTPClient
	if httpClient == nil {
		httpClient = newSafeCIMDHTTPClient()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return fallbackOrExisting("URL inválida")
	}
	req.Header.Set("Accept", "application/json, */*;q=0.8")
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; MisivaOAuth/0.3; +https://modelcontextprotocol.io)")

	res, err := httpClient.Do(req)
	if err != nil {
		return fallbackOrExisting(err.Error())
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return fallbackOrExisting("HTTP " + res.Status)
	}

	var doc struct {
		ClientID                string   `json:"client_id"`
		ClientName              string   `json:"client_name"`
		ClientURI               string   `json:"client_uri"`
		RedirectURIs            []string `json:"redirect_uris"`
		GrantTypes              []string `json:"grant_types"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 32*1024)).Decode(&doc); err != nil {
		return fallbackOrExisting("JSON inválido")
	}

	// Seguridad obligatoria CIMD: el campo client_id dentro del JSON debe coincidir exactamente con la URL solicitada.
	if strings.TrimSpace(doc.ClientID) != clientID {
		log.Printf("[misiva-go] CIMD rechazado: client_id interno %q != %q", doc.ClientID, clientID)
		return store.OAuthClient{}, store.ErrNotFound
	}
	authMethod := strings.TrimSpace(doc.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "none"
	}
	if authMethod != "none" {
		log.Printf("[misiva-go] CIMD rechazado: token_endpoint_auth_method=%q no permitido en clientes públicos", authMethod)
		return store.OAuthClient{}, store.ErrNotFound
	}

	if len(doc.RedirectURIs) == 0 || len(doc.RedirectURIs) > maxOAuthRedirectURIs {
		log.Printf("[misiva-go] CIMD rechazado: redirect_uris vacías o excesivas (%d)", len(doc.RedirectURIs))
		return store.OAuthClient{}, store.ErrNotFound
	}
	cleanRedirects := make([]string, 0, len(doc.RedirectURIs))
	seen := make(map[string]bool, len(doc.RedirectURIs))
	for _, rawURI := range doc.RedirectURIs {
		trimmed := strings.TrimSpace(rawURI)
		if !validateOAuthRedirectURI(trimmed) {
			log.Printf("[misiva-go] CIMD rechazado: redirect_uri no válida %q", trimmed)
			return store.OAuthClient{}, store.ErrNotFound
		}
		if !seen[trimmed] {
			seen[trimmed] = true
			cleanRedirects = append(cleanRedirects, trimmed)
		}
	}

	clientName := strings.TrimSpace(doc.ClientName)
	if clientName == "" {
		if u, err := url.Parse(clientID); err == nil && u.Hostname() != "" {
			clientName = u.Hostname()
		} else {
			clientName = "Cliente MCP"
		}
	}
	if utf8.RuneCountInString(clientName) > 120 {
		clientName = string([]rune(clientName)[:120])
	}

	clientURI := strings.TrimSpace(doc.ClientURI)
	if !validOptionalHTTPURL(clientURI) {
		clientURI = ""
	}

	return s.store.UpsertOAuthClient(ctx, store.OAuthClient{
		ClientID:                clientID,
		ClientName:              clientName,
		ClientURI:               clientURI,
		RedirectURIs:            cleanRedirects,
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethod: "none",
	})
}

// handleOAuthRegister implementa el registro dinámico de clientes MCP según RFC 7591.
func (s *Server) handleOAuthRegister(w http.ResponseWriter, r *http.Request) {
	rlKey := s.rateLimitKey("oauth_register", r, "dcr")
	allowed, err := s.store.AllowAuthAttempt(r.Context(), rlKey, 30, 15*time.Minute, 15*time.Minute)
	if err == nil && !allowed {
		writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "Demasiados registros de cliente desde esta IP. Intente más tarde.")
		return
	}

	var req struct {
		RedirectURIs            []string `json:"redirect_uris"`
		ClientName              string   `json:"client_name"`
		ClientURI               string   `json:"client_uri"`
		GrantTypes              []string `json:"grant_types"`
		ResponseTypes           []string `json:"response_types"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
		Scope                   string   `json:"scope"`
	}
	if err := readJSON(r, 32*1024, &req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "Cuerpo JSON de registro inválido.")
		return
	}

	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > maxOAuthRedirectURIs {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "Debe registrar entre 1 y 25 redirect_uris válidas.")
		return
	}
	cleanRedirects := make([]string, 0, len(req.RedirectURIs))
	seenURI := make(map[string]bool, len(req.RedirectURIs))
	for _, rawURI := range req.RedirectURIs {
		trimmed := strings.TrimSpace(rawURI)
		if !validateOAuthRedirectURI(trimmed) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "URI de redirección no permitida: "+trimmed)
			return
		}
		if !seenURI[trimmed] {
			seenURI[trimmed] = true
			cleanRedirects = append(cleanRedirects, trimmed)
		}
	}

	clientName := strings.TrimSpace(req.ClientName)
	if clientName == "" {
		clientName = "Cliente MCP"
	}
	if utf8.RuneCountInString(clientName) > 120 {
		clientName = string([]rune(clientName)[:120])
	}

	clientURI := strings.TrimSpace(req.ClientURI)
	if !validOptionalHTTPURL(clientURI) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "client_uri debe ser una URL HTTP/HTTPS válida.")
		return
	}

	// RFC 7591 §2: Intersectamos grant_types solicitados con los soportados por Misiva,
	// exigiendo que authorization_code esté incluido (sin fallar si el cliente envía grants opcionales extra como jwt-bearer).
	grantTypes := []string{"authorization_code", "refresh_token"}
	if len(req.GrantTypes) > 0 {
		cleanGrants := make([]string, 0, 2)
		seenGrant := make(map[string]bool)
		hasAuthCode := false
		for _, g := range req.GrantTypes {
			g = strings.TrimSpace(g)
			if g == "authorization_code" {
				hasAuthCode = true
			}
			if (g == "authorization_code" || g == "refresh_token") && !seenGrant[g] {
				seenGrant[g] = true
				cleanGrants = append(cleanGrants, g)
			}
		}
		if !hasAuthCode {
			writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "grant_types debe incluir authorization_code.")
			return
		}
		grantTypes = cleanGrants
	}

	if len(req.ResponseTypes) > 0 {
		hasCode := false
		for _, rt := range req.ResponseTypes {
			if strings.TrimSpace(rt) == "code" {
				hasCode = true
				break
			}
		}
		if !hasCode {
			writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "response_types debe incluir code.")
			return
		}
	}

	authMethod := strings.TrimSpace(req.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "none"
	}
	if authMethod != "none" && authMethod != "client_secret_post" && authMethod != "client_secret_basic" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "token_endpoint_auth_method no soportado: "+authMethod)
		return
	}

	var rawSecret, secretHash string
	if authMethod != "none" {
		rnd, err := security.RandomToken(32)
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "No se pudo generar el secreto del cliente.")
			return
		}
		rawSecret = "misiva_cs_" + rnd
		secretHash = security.SHA256Hex(rawSecret)
	}

	rndID, err := security.RandomToken(18)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "No se pudo generar el identificador del cliente.")
		return
	}

	created, err := s.store.CreateOAuthClient(r.Context(), store.OAuthClient{
		ClientID:                "mcp_" + rndID,
		ClientSecretHash:        secretHash,
		ClientName:              clientName,
		ClientURI:               clientURI,
		RedirectURIs:            cleanRedirects,
		GrantTypes:              grantTypes,
		TokenEndpointAuthMethod: authMethod,
	})
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "No se pudo registrar el cliente OAuth.")
		return
	}

	_ = s.store.RecordAudit(r.Context(), "", "oauth.client_registered", clientIP(r), "client_id="+created.ClientID+" name="+created.ClientName)

	resp := map[string]any{
		"client_id":                  created.ClientID,
		"client_id_issued_at":        created.CreatedAt.Unix(),
		"client_name":                created.ClientName,
		"redirect_uris":              created.RedirectURIs,
		"grant_types":                created.GrantTypes,
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": created.TokenEndpointAuthMethod,
		"scope":                      strings.Join(store.AllValidScopes, " "),
	}
	if created.ClientURI != "" {
		resp["client_uri"] = created.ClientURI
	}
	if rawSecret != "" {
		resp["client_secret"] = rawSecret
		resp["client_secret_expires_at"] = 0
	}
	writeJSON(w, http.StatusCreated, resp)
}

// ---------------------------------------------------------------------------
// Authorization Endpoint (OAuth 2.1 + PKCE S256 obligatorio)
// ---------------------------------------------------------------------------

var ignoredCompatibilityScopes = map[string]bool{
	"openid":         true,
	"profile":        true,
	"email":          true,
	"offline_access": true,
	"mcp":            true,
}

func parseRequestedOAuthScopes(raw string, defaultIfEmpty bool) ([]string, error) {
	fields := strings.Fields(strings.ReplaceAll(raw, ",", " "))
	if len(fields) == 0 {
		if defaultIfEmpty {
			return append([]string(nil), store.DefaultTokenScopes...), nil
		}
		return nil, nil
	}
	seen := make(map[string]bool, len(fields))
	clean := make([]string, 0, len(fields))
	for _, sc := range fields {
		sc = strings.TrimSpace(sc)
		if sc == "" || ignoredCompatibilityScopes[sc] {
			continue
		}
		if !store.ValidScopes[sc] {
			return nil, errors.New("Permiso OAuth desconocido: " + sc)
		}
		if !seen[sc] {
			seen[sc] = true
			clean = append(clean, sc)
		}
	}
	if len(clean) == 0 && defaultIfEmpty {
		return append([]string(nil), store.DefaultTokenScopes...), nil
	}
	return clean, nil
}

func validPKCEChallengeFormat(ch string) bool {
	if len(ch) < 43 || len(ch) > 128 {
		return false
	}
	for i := 0; i < len(ch); i++ {
		c := ch[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func containsExactString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func buildOAuthRedirectURL(redirectURI string, params map[string]string) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// handleOAuthAuthorizeInfo valida los parámetros OAuth 2.1 antes de mostrar la pantalla de consentimiento.
func (s *Server) handleOAuthAuthorizeInfo(w http.ResponseWriter, r *http.Request) {
	// Si un navegador llega directamente al backend pidiendo HTML, redirige a la UI de consentimiento en /oauth/authorize.
	accept := r.Header.Get("Accept")
	if strings.Contains(accept, "text/html") && !strings.Contains(accept, "application/json") {
		target := s.publicOrigin(r) + "/oauth/authorize"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	q := r.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	responseType := strings.TrimSpace(q.Get("response_type"))
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))
	if codeChallengeMethod == "" && codeChallenge != "" {
		codeChallengeMethod = "S256"
	}

	if clientID == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Falta el parámetro obligatorio client_id.")
		return
	}

	client, err := s.resolveOAuthClient(r.Context(), clientID)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client", "El cliente OAuth no está registrado ni publica un documento de metadatos válido.")
		return
	}

	if redirectURI == "" {
		if len(client.RedirectURIs) == 1 {
			redirectURI = client.RedirectURIs[0]
		} else {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Debe especificar el parámetro redirect_uri.")
			return
		}
	}
	if !matchesRegisteredRedirectURI(client.RedirectURIs, redirectURI) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri no coincide con las URIs autorizadas para este cliente.")
		return
	}

	if responseType != "code" {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_response_type", "OAuth 2.1 requiere response_type=code.")
		return
	}
	if !validPKCEChallengeFormat(codeChallenge) || !strings.EqualFold(codeChallengeMethod, "S256") {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "OAuth 2.1 para MCP exige PKCE con code_challenge y code_challenge_method=S256.")
		return
	}

	requestedScopes, err := parseRequestedOAuthScopes(q.Get("scope"), true)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_scope", err.Error())
		return
	}

	var authUser any
	authenticated := false
	if p, err := s.authenticateRequest(r); err == nil && p != nil && p.AuthKind == "session" {
		authenticated = true
		authUser = p.User
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"client": map[string]any{
			"clientId":   client.ClientID,
			"clientName": client.ClientName,
			"clientUri":  client.ClientURI,
			"redirectHost": func() string {
				if u, err := url.Parse(redirectURI); err == nil {
					if u.Host != "" {
						return u.Scheme + "://" + u.Host
					}
					return u.Scheme + "://"
				}
				return redirectURI
			}(),
		},
		"redirectUri":     redirectURI,
		"requestedScopes": requestedScopes,
		"availableScopes": store.AllValidScopes,
		"authenticated":   authenticated,
		"user":            authUser,
		"oauthProviders":  s.cfg.EnabledOAuthProviders(),
	})
}

// handleOAuthAuthorizeSubmit procesa la decisión del usuario (aprobar o rechazar) y emite un código PKCE de un solo uso.
func (s *Server) handleOAuthAuthorizeSubmit(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromCtx(r.Context())

	var req struct {
		ClientID            string   `json:"clientId"`
		RedirectURI         string   `json:"redirectUri"`
		State               string   `json:"state"`
		CodeChallenge       string   `json:"codeChallenge"`
		CodeChallengeMethod string   `json:"codeChallengeMethod"`
		Resource            string   `json:"resource"`
		Scopes              []string `json:"scopes"`
		Approve             bool     `json:"approve"`
	}
	if err := readJSON(r, 32*1024, &req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Datos de autorización inválidos.")
		return
	}

	clientID := strings.TrimSpace(req.ClientID)
	redirectURI := strings.TrimSpace(req.RedirectURI)
	client, err := s.resolveOAuthClient(r.Context(), clientID)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client", "Cliente OAuth desconocido.")
		return
	}
	if redirectURI == "" && len(client.RedirectURIs) == 1 {
		redirectURI = client.RedirectURIs[0]
	}
	// Seguridad crítica OAuth 2.1: NUNCA redirigir antes de comprobar que redirect_uri pertenece al cliente.
	if !matchesRegisteredRedirectURI(client.RedirectURIs, redirectURI) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri no coincide con el registro del cliente.")
		return
	}

	origin := s.publicOrigin(r)
	state := strings.TrimSpace(req.State)

	if !req.Approve {
		target, err := buildOAuthRedirectURL(redirectURI, map[string]string{
			"error":             "access_denied",
			"error_description": "El usuario canceló la autorización en Misiva.",
			"state":             state,
			"iss":               origin,
		})
		if err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri inválida.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"redirectTo": target})
		return
	}

	method := strings.TrimSpace(req.CodeChallengeMethod)
	if method == "" {
		method = "S256"
	}
	challenge := strings.TrimSpace(req.CodeChallenge)
	if !validPKCEChallengeFormat(challenge) || !strings.EqualFold(method, "S256") {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Se requiere PKCE code_challenge S256 válido.")
		return
	}

	scopes, err := parseRequestedOAuthScopes(strings.Join(req.Scopes, " "), true)
	if err != nil || len(scopes) == 0 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "Seleccione al menos un permiso válido.")
		return
	}

	rndCode, err := security.RandomToken(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "No se pudo generar el código de autorización.")
		return
	}
	rawCode := "misiva_ac_" + rndCode

	err = s.store.CreateOAuthAuthCode(r.Context(), store.OAuthAuthCode{
		CodeHash:            security.SHA256Hex(rawCode),
		ClientID:            client.ClientID,
		UserID:              p.User.ID,
		RedirectURI:         redirectURI,
		Scopes:              scopes,
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		Resource:            strings.TrimSpace(req.Resource),
		ExpiresAt:           time.Now().UTC().Add(5 * time.Minute),
	})
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "No se pudo registrar el código de autorización.")
		return
	}

	_ = s.store.RecordAudit(r.Context(), p.User.ID, "oauth.mcp_authorized", clientIP(r), "client="+client.ClientName+" scopes="+strings.Join(scopes, ","))

	target, err := buildOAuthRedirectURL(redirectURI, map[string]string{
		"code":  rawCode,
		"state": state,
		"iss":   origin,
	})
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri inválida.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"redirectTo": target})
}

// ---------------------------------------------------------------------------
// Token Endpoint & Revocation (OAuth 2.1 + Refresh Rotation + RFC 7009)
// ---------------------------------------------------------------------------

type oauthTokenParams struct {
	GrantType    string `json:"grant_type"`
	Code         string `json:"code"`
	RedirectURI  string `json:"redirect_uri"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	CodeVerifier string `json:"code_verifier"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
	Resource     string `json:"resource"`
	Token        string `json:"token"`
	UsedBasic    bool   `json:"-"`
}

func parseOAuthTokenParams(r *http.Request) (oauthTokenParams, error) {
	var out oauthTokenParams
	ct := strings.ToLower(r.Header.Get("Content-Type"))

	if strings.Contains(ct, "application/json") {
		if err := readJSON(r, 32*1024, &out); err != nil {
			return oauthTokenParams{}, err
		}
	} else {
		r.Body = http.MaxBytesReader(nil, r.Body, 32*1024)
		if err := r.ParseForm(); err != nil {
			return oauthTokenParams{}, err
		}
		out.GrantType = strings.TrimSpace(r.PostFormValue("grant_type"))
		out.Code = strings.TrimSpace(r.PostFormValue("code"))
		out.RedirectURI = strings.TrimSpace(r.PostFormValue("redirect_uri"))
		out.ClientID = strings.TrimSpace(r.PostFormValue("client_id"))
		out.ClientSecret = r.PostFormValue("client_secret")
		out.CodeVerifier = strings.TrimSpace(r.PostFormValue("code_verifier"))
		out.RefreshToken = strings.TrimSpace(r.PostFormValue("refresh_token"))
		out.Scope = strings.TrimSpace(r.PostFormValue("scope"))
		out.Resource = strings.TrimSpace(r.PostFormValue("resource"))
		out.Token = strings.TrimSpace(r.PostFormValue("token"))
	}

	// RFC 6749 §2.3.1: client_secret_basic codifica client_id y client_secret con application/x-www-form-urlencoded antes de Base64.
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 6 && strings.EqualFold(auth[:6], "Basic ") {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[6:]))
		if err == nil {
			pair := string(raw)
			if idx := strings.IndexByte(pair, ':'); idx >= 0 {
				idPart, err1 := url.QueryUnescape(pair[:idx])
				secPart, err2 := url.QueryUnescape(pair[idx+1:])
				if err1 != nil {
					idPart = pair[:idx]
				}
				if err2 != nil {
					secPart = pair[idx+1:]
				}
				if out.ClientID == "" {
					out.ClientID = strings.TrimSpace(idPart)
				}
				if out.ClientSecret == "" {
					out.ClientSecret = secPart
				}
				out.UsedBasic = true
			}
		}
	}
	return out, nil
}

func verifyOAuthClientSecret(w http.ResponseWriter, client store.OAuthClient, secret string, usedBasic bool) bool {
	if client.TokenEndpointAuthMethod == "none" && client.ClientSecretHash == "" {
		return true
	}
	if secret == "" || !security.ConstantTimeEqual(security.SHA256Hex(secret), client.ClientSecretHash) {
		if usedBasic || client.TokenEndpointAuthMethod == "client_secret_basic" {
			w.Header().Set("WWW-Authenticate", `Basic realm="misiva-oauth"`)
		}
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "Credenciales de cliente OAuth inválidas.")
		return false
	}
	return true
}

func mintOAuthTokenStrings() (rawAccess, accessPrefix, rawRefresh string, err error) {
	accRnd, err := security.RandomToken(36)
	if err != nil {
		return "", "", "", err
	}
	refRnd, err := security.RandomToken(36)
	if err != nil {
		return "", "", "", err
	}
	rawAccess = "misiva_mcp_" + accRnd
	accessPrefix = rawAccess
	if len(accessPrefix) > 22 {
		accessPrefix = accessPrefix[:22]
	}
	rawRefresh = "misiva_rt_" + refRnd
	return rawAccess, accessPrefix, rawRefresh, nil
}

func (s *Server) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	rlKey := s.rateLimitKey("oauth_token", r, "token")
	allowed, err := s.store.AllowAuthAttempt(r.Context(), rlKey, 60, 5*time.Minute, 5*time.Minute)
	if err == nil && !allowed {
		writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "Demasiadas solicitudes de token. Intente en unos minutos.")
		return
	}

	params, err := parseOAuthTokenParams(r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "No se pudieron leer los parámetros del endpoint de token.")
		return
	}

	switch params.GrantType {
	case "authorization_code":
		s.handleTokenAuthCodeGrant(w, r, params)
	case "refresh_token":
		s.handleTokenRefreshGrant(w, r, params)
	case "":
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Falta grant_type.")
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "Solo se admiten authorization_code y refresh_token.")
	}
}

func (s *Server) handleTokenAuthCodeGrant(w http.ResponseWriter, r *http.Request, params oauthTokenParams) {
	if params.Code == "" || params.CodeVerifier == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "authorization_code requiere code y code_verifier (PKCE S256).")
		return
	}

	consumed, err := s.store.ConsumeOAuthAuthCode(r.Context(), security.SHA256Hex(params.Code))
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "El código de autorización es inválido, ya fue utilizado o expiró.")
		return
	}

	if params.ClientID != "" && params.ClientID != consumed.ClientID {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id no coincide con el código emitido.")
		return
	}

	client, err := s.store.GetOAuthClient(r.Context(), consumed.ClientID)
	if err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "Cliente OAuth no encontrado.")
		return
	}
	if !verifyOAuthClientSecret(w, client, params.ClientSecret, params.UsedBasic) {
		return
	}

	if consumed.RedirectURI != "" && params.RedirectURI != consumed.RedirectURI {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri no coincide con la autorización original.")
		return
	}

	if !strings.EqualFold(consumed.CodeChallengeMethod, "S256") || !security.VerifyPKCES256(params.CodeVerifier, consumed.CodeChallenge) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Verificación PKCE S256 fallida.")
		return
	}

	user, err := s.store.GetUserByID(r.Context(), consumed.UserID)
	if err != nil || !user.Active {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "La cuenta de usuario no está activa.")
		return
	}

	rawAccess, accessPrefix, rawRefresh, err := mintOAuthTokenStrings()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "No se pudieron generar los tokens OAuth.")
		return
	}

	now := time.Now().UTC()
	accessTTL := time.Duration(s.cfg.OAuthAccessTokenTTLSeconds) * time.Second
	refreshTTL := time.Duration(s.cfg.OAuthRefreshTokenDays) * 24 * time.Hour

	resource := params.Resource
	if resource == "" {
		resource = consumed.Resource
	}

	_, err = s.store.CreateOAuthTokenPair(r.Context(), store.OAuthTokenPairInput{
		UserID:           user.ID,
		ClientID:         client.ClientID,
		TokenName:        "OAuth · " + client.ClientName,
		AccessPrefix:     accessPrefix,
		AccessTokenHash:  security.SHA256Hex(rawAccess),
		RefreshTokenHash: security.SHA256Hex(rawRefresh),
		Scopes:           consumed.Scopes,
		Resource:         resource,
		AccessExpiresAt:  now.Add(accessTTL),
		RefreshExpiresAt: now.Add(refreshTTL),
	})
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "No se pudo guardar el par de tokens OAuth.")
		return
	}

	_ = s.store.RecordAudit(r.Context(), user.ID, "oauth.token_issued", clientIP(r), "client="+client.ClientName)

	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  rawAccess,
		"token_type":    "Bearer",
		"expires_in":    s.cfg.OAuthAccessTokenTTLSeconds,
		"refresh_token": rawRefresh,
		"scope":         strings.Join(consumed.Scopes, " "),
	})
}

func (s *Server) handleTokenRefreshGrant(w http.ResponseWriter, r *http.Request, params oauthTokenParams) {
	if params.RefreshToken == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Falta refresh_token.")
		return
	}

	var tokenName = "OAuth MCP"
	if params.ClientID != "" {
		client, err := s.store.GetOAuthClient(r.Context(), params.ClientID)
		if err != nil {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "Cliente OAuth desconocido.")
			return
		}
		if !verifyOAuthClientSecret(w, client, params.ClientSecret, params.UsedBasic) {
			return
		}
		tokenName = "OAuth · " + client.ClientName
	}

	narrowedScopes, err := parseRequestedOAuthScopes(params.Scope, false)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_scope", err.Error())
		return
	}

	rawAccess, accessPrefix, rawRefresh, err := mintOAuthTokenStrings()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "No se pudieron generar los tokens OAuth.")
		return
	}

	now := time.Now().UTC()
	accessTTL := time.Duration(s.cfg.OAuthAccessTokenTTLSeconds) * time.Second
	refreshTTL := time.Duration(s.cfg.OAuthRefreshTokenDays) * 24 * time.Hour

	rotated, err := s.store.RotateOAuthRefreshToken(r.Context(), security.SHA256Hex(params.RefreshToken), store.OAuthTokenPairInput{
		ClientID:         params.ClientID,
		TokenName:        tokenName,
		AccessPrefix:     accessPrefix,
		AccessTokenHash:  security.SHA256Hex(rawAccess),
		RefreshTokenHash: security.SHA256Hex(rawRefresh),
		Scopes:           narrowedScopes,
		Resource:         params.Resource,
		AccessExpiresAt:  now.Add(accessTTL),
		RefreshExpiresAt: now.Add(refreshTTL),
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "No se pueden ampliar los permisos originalmente concedidos.")
			return
		}
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "El refresh_token es inválido, expiró o fue revocado.")
		return
	}

	// Si el cliente era confidencial y no envió client_id explícito en el body, verificamos que no requiriera secreto.
	if params.ClientID == "" && rotated.ClientID != "" {
		if client, err := s.store.GetOAuthClient(r.Context(), rotated.ClientID); err == nil {
			if client.ClientSecretHash != "" && !verifyOAuthClientSecret(w, client, params.ClientSecret, params.UsedBasic) {
				// Si falló la autenticación de cliente confidencial, revocamos inmediatamente el par recién rotado.
				_ = s.store.RevokeOAuthTokenByHash(r.Context(), security.SHA256Hex(rawAccess))
				return
			}
		}
	}

	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  rawAccess,
		"token_type":    "Bearer",
		"expires_in":    s.cfg.OAuthAccessTokenTTLSeconds,
		"refresh_token": rawRefresh,
		"scope":         strings.Join(rotated.Scopes, " "),
	})
}

// handleOAuthRevoke implementa RFC 7009 OAuth 2.0 Token Revocation.
func (s *Server) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	params, err := parseOAuthTokenParams(r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Solicitud de revocación inválida.")
		return
	}
	if params.ClientID != "" {
		client, err := s.store.GetOAuthClient(r.Context(), params.ClientID)
		if err != nil {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "Cliente OAuth desconocido.")
			return
		}
		if !verifyOAuthClientSecret(w, client, params.ClientSecret, params.UsedBasic) {
			return
		}
	}
	if params.Token != "" {
		_ = s.store.RevokeOAuthTokenByHash(r.Context(), security.SHA256Hex(params.Token))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
