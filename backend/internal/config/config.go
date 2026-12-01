package config

import (
	"crypto/rand"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// OAuthProviderConfig define un proveedor externo OAuth 2.0 / OIDC (Google, GitHub, SSO).
type OAuthProviderConfig struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	ClientID     string   `json:"-"`
	ClientSecret string   `json:"-"`
	AuthURL      string   `json:"-"`
	TokenURL     string   `json:"-"`
	UserInfoURL  string   `json:"-"`
	Scopes       []string `json:"-"`
}

// Config centraliza toda la configuración del backend en Go de Misiva.
type Config struct {
	Host                       string
	Port                       string
	DBDriver                   string // "sqlite" o "postgres"
	DatabaseURL                string
	SQLitePath                 string
	AppOrigin                  string
	AllowedOrigins             []string
	SessionDays                int
	CookieSecure               bool
	OAuthStateSecret           []byte
	OAuthAccessTokenTTLSeconds int
	OAuthRefreshTokenDays      int
	OAuthProviders             map[string]OAuthProviderConfig
	StaticOAuthClientID        string
	StaticOAuthClientSecret    string
	StaticOAuthRedirectURIs    []string
}

// Load construye la configuración leyendo variables de entorno con valores seguros por defecto.
func Load() Config {
	host := firstNonEmpty(os.Getenv("GO_HOST"), os.Getenv("HOSTNAME"), "127.0.0.1")
	port := firstNonEmpty(os.Getenv("GO_PORT"), os.Getenv("PORT"), "8080")
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	driver := strings.ToLower(strings.TrimSpace(os.Getenv("DB_DRIVER")))

	if dbURL == "" && (driver == "postgres" || strings.TrimSpace(os.Getenv("POSTGRES_HOST")) != "" || strings.TrimSpace(os.Getenv("PGHOST")) != "") {
		dbURL = buildPostgresURLFromEnv()
	}

	if driver == "" {
		if dbURL != "" {
			driver = "postgres"
		} else {
			driver = "sqlite"
		}
	}

	sqlitePath := strings.TrimSpace(os.Getenv("SQLITE_PATH"))
	if sqlitePath == "" {
		storageDir := strings.TrimSpace(os.Getenv("MAILING_STORAGE_DIR"))
		if storageDir == "" {
			// Si se ejecuta desde /backend en desarrollo, usa ../storage si existe la raíz del monorepo.
			if _, err := os.Stat(filepath.Join("..", "package.json")); err == nil {
				storageDir = filepath.Join("..", "storage")
			} else {
				storageDir = "storage"
			}
		}
		sqlitePath = filepath.Join(storageDir, "misiva.db")
	}

	// Soporta APP_ORIGIN explícito y variables mágicas de plataformas como Coolify
	// (incluso cuando Coolify inyecta varios dominios separados por comas).
	rawAppOrigins := firstNonEmpty(
		os.Getenv("APP_ORIGIN"),
		os.Getenv("COOLIFY_PUBLIC_URL"),
		os.Getenv("SERVICE_URL_MISIVA_3000"),
		os.Getenv("SERVICE_URL_MISIVA"),
		os.Getenv("COOLIFY_URL"),
	)
	appOriginsList := parseOriginsCSV(rawAppOrigins)
	appOrigin := selectPreferredOrigin(appOriginsList)

	origins := parseOriginsCSV(os.Getenv("CORS_ALLOWED_ORIGINS"))
	for _, ao := range appOriginsList {
		if !contains(origins, ao) {
			origins = append(origins, ao)
		}
	}
	for _, local := range []string{"http://localhost:3000", "http://127.0.0.1:3000"} {
		if !contains(origins, local) {
			origins = append(origins, local)
		}
	}

	sessionDays := 30
	if v, err := strconv.Atoi(os.Getenv("SESSION_DAYS")); err == nil && v > 0 && v <= 365 {
		sessionDays = v
	}

	cookieSecure := os.Getenv("COOKIE_SECURE") == "1"
	for _, ao := range appOriginsList {
		if strings.HasPrefix(strings.ToLower(ao), "https://") {
			cookieSecure = true
			break
		}
	}

	stateSecret := []byte(strings.TrimSpace(os.Getenv("OAUTH_STATE_SECRET")))
	if len(stateSecret) < 32 {
		ephemeral := make([]byte, 32)
		_, _ = rand.Read(ephemeral)
		stateSecret = ephemeral
	}

	accessTTL := 3600
	if v, err := strconv.Atoi(os.Getenv("OAUTH_ACCESS_TOKEN_TTL_SECONDS")); err == nil && v >= 300 && v <= 86400*30 {
		accessTTL = v
	}

	refreshDays := 30
	if v, err := strconv.Atoi(os.Getenv("OAUTH_REFRESH_TOKEN_DAYS")); err == nil && v >= 1 && v <= 365 {
		refreshDays = v
	}

	staticClientID := strings.TrimSpace(os.Getenv("MCP_OAUTH_CLIENT_ID"))
	staticClientSecret := strings.TrimSpace(os.Getenv("MCP_OAUTH_CLIENT_SECRET"))
	staticRedirectURIs := parseRawCSV(os.Getenv("MCP_OAUTH_REDIRECT_URIS"))

	return Config{
		Host:                       host,
		Port:                       port,
		DBDriver:                   driver,
		DatabaseURL:                dbURL,
		SQLitePath:                 sqlitePath,
		AppOrigin:                  appOrigin,
		AllowedOrigins:             origins,
		SessionDays:                sessionDays,
		CookieSecure:               cookieSecure,
		OAuthStateSecret:           stateSecret,
		OAuthAccessTokenTTLSeconds: accessTTL,
		OAuthRefreshTokenDays:      refreshDays,
		OAuthProviders:             loadOAuthProviders(),
		StaticOAuthClientID:        staticClientID,
		StaticOAuthClientSecret:    staticClientSecret,
		StaticOAuthRedirectURIs:    staticRedirectURIs,
	}
}

func (c Config) Addr() string {
	return net.JoinHostPort(c.Host, c.Port)
}

// EnabledOAuthProviders devuelve los proveedores externos configurados en orden determinista.
func (c Config) EnabledOAuthProviders() []OAuthProviderConfig {
	order := []string{"google", "github", "oidc"}
	out := make([]OAuthProviderConfig, 0, len(c.OAuthProviders))
	for _, key := range order {
		if p, ok := c.OAuthProviders[key]; ok {
			out = append(out, p)
		}
	}
	return out
}

func loadOAuthProviders() map[string]OAuthProviderConfig {
	providers := make(map[string]OAuthProviderConfig)

	if id, sec := strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_ID")), strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_SECRET")); id != "" && sec != "" {
		providers["google"] = OAuthProviderConfig{
			ID:           "google",
			Name:         "Google",
			ClientID:     id,
			ClientSecret: sec,
			AuthURL:      firstNonEmpty(os.Getenv("GOOGLE_AUTH_URL"), "https://accounts.google.com/o/oauth2/v2/auth"),
			TokenURL:     firstNonEmpty(os.Getenv("GOOGLE_TOKEN_URL"), "https://oauth2.googleapis.com/token"),
			UserInfoURL:  firstNonEmpty(os.Getenv("GOOGLE_USERINFO_URL"), "https://openidconnect.googleapis.com/v1/userinfo"),
			Scopes:       []string{"openid", "email", "profile"},
		}
	}

	if id, sec := strings.TrimSpace(os.Getenv("GITHUB_CLIENT_ID")), strings.TrimSpace(os.Getenv("GITHUB_CLIENT_SECRET")); id != "" && sec != "" {
		providers["github"] = OAuthProviderConfig{
			ID:           "github",
			Name:         "GitHub",
			ClientID:     id,
			ClientSecret: sec,
			AuthURL:      firstNonEmpty(os.Getenv("GITHUB_AUTH_URL"), "https://github.com/login/oauth/authorize"),
			TokenURL:     firstNonEmpty(os.Getenv("GITHUB_TOKEN_URL"), "https://github.com/login/oauth/access_token"),
			UserInfoURL:  firstNonEmpty(os.Getenv("GITHUB_USERINFO_URL"), "https://api.github.com/user"),
			Scopes:       []string{"read:user", "user:email"},
		}
	}

	oidcID := strings.TrimSpace(os.Getenv("OIDC_CLIENT_ID"))
	oidcSec := strings.TrimSpace(os.Getenv("OIDC_CLIENT_SECRET"))
	oidcAuth := strings.TrimSpace(os.Getenv("OIDC_AUTH_URL"))
	oidcToken := strings.TrimSpace(os.Getenv("OIDC_TOKEN_URL"))
	oidcUser := strings.TrimSpace(os.Getenv("OIDC_USERINFO_URL"))
	if oidcID != "" && oidcSec != "" && oidcAuth != "" && oidcToken != "" && oidcUser != "" {
		rawScopes := firstNonEmpty(os.Getenv("OIDC_SCOPES"), "openid email profile")
		providers["oidc"] = OAuthProviderConfig{
			ID:           "oidc",
			Name:         firstNonEmpty(os.Getenv("OIDC_DISPLAY_NAME"), "SSO"),
			ClientID:     oidcID,
			ClientSecret: oidcSec,
			AuthURL:      oidcAuth,
			TokenURL:     oidcToken,
			UserInfoURL:  oidcUser,
			Scopes:       strings.Fields(rawScopes),
		}
	}

	return providers
}

// buildPostgresURLFromEnv construye una URL PostgreSQL escapando de forma segura
// caracteres especiales en contraseñas generadas con openssl (ej. '/', '+', '=', '@', '#').
func buildPostgresURLFromEnv() string {
	pgHost := firstNonEmpty(os.Getenv("POSTGRES_HOST"), os.Getenv("PGHOST"))
	if pgHost == "" {
		return ""
	}
	pgPort := firstNonEmpty(os.Getenv("POSTGRES_PORT"), os.Getenv("PGPORT"), "5432")
	pgUser := firstNonEmpty(os.Getenv("POSTGRES_USER"), os.Getenv("PGUSER"), "misiva")
	pgPass := firstNonEmpty(os.Getenv("POSTGRES_PASSWORD"), os.Getenv("PGPASSWORD"))
	pgDB := firstNonEmpty(os.Getenv("POSTGRES_DB"), os.Getenv("PGDATABASE"), "misiva")
	sslMode := firstNonEmpty(os.Getenv("POSTGRES_SSLMODE"), os.Getenv("PGSSLMODE"))
	if sslMode == "" {
		if os.Getenv("DATABASE_SSL") == "1" {
			sslMode = "require"
		} else {
			sslMode = "disable"
		}
	}

	q := url.Values{}
	q.Set("sslmode", sslMode)

	u := &url.URL{
		Scheme:   "postgresql",
		User:     url.UserPassword(pgUser, pgPass),
		Host:     net.JoinHostPort(pgHost, pgPort),
		Path:     "/" + strings.TrimPrefix(pgDB, "/"),
		RawQuery: q.Encode(),
	}
	return u.String()
}

func normalizeOrigin(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return scheme + "://" + u.Host
}

func selectPreferredOrigin(origins []string) string {
	for _, o := range origins {
		if strings.HasPrefix(strings.ToLower(o), "https://") {
			return o
		}
	}
	if len(origins) > 0 {
		return origins[0]
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func parseOriginsCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := normalizeOrigin(p)
		if t != "" && !contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

func parseRawCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := strings.TrimSpace(p)
		if t != "" && !contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

func contains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
