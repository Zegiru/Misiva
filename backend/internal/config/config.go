package config

import (
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config centraliza toda la configuración del backend en Go de Misiva.
type Config struct {
	Host           string
	Port           string
	DBDriver       string // "sqlite" o "postgres"
	DatabaseURL    string
	SQLitePath     string
	AppOrigin      string
	AllowedOrigins []string
	SessionDays    int
	CookieSecure   bool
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
	appOrigin := ""
	if len(appOriginsList) > 0 {
		appOrigin = appOriginsList[0]
	}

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

	return Config{
		Host:           host,
		Port:           port,
		DBDriver:       driver,
		DatabaseURL:    dbURL,
		SQLitePath:     sqlitePath,
		AppOrigin:      appOrigin,
		AllowedOrigins: origins,
		SessionDays:    sessionDays,
		CookieSecure:   cookieSecure,
	}
}

func (c Config) Addr() string {
	return net.JoinHostPort(c.Host, c.Port)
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
	return strings.TrimRight(strings.TrimSpace(raw), "/")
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

func contains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
