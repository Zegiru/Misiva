package config

import (
	"net/url"
	"testing"
)

func TestLoadBuildsSafePostgresURLWithSpecialChars(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DB_DRIVER", "postgres")
	t.Setenv("POSTGRES_HOST", "postgres")
	t.Setenv("POSTGRES_PORT", "5432")
	t.Setenv("POSTGRES_USER", "misiva")
	t.Setenv("POSTGRES_PASSWORD", "aB3/x9+kLm==@#%:")
	t.Setenv("POSTGRES_DB", "misiva_prod")
	t.Setenv("POSTGRES_SSLMODE", "disable")
	t.Setenv("APP_ORIGIN", "https://misiva.ejemplo.com/")

	cfg := Load()
	if cfg.DBDriver != "postgres" {
		t.Fatalf("esperaba driver postgres, obtuvo %q", cfg.DBDriver)
	}
	if cfg.AppOrigin != "https://misiva.ejemplo.com" {
		t.Fatalf("esperaba APP_ORIGIN sin barra final, obtuvo %q", cfg.AppOrigin)
	}
	if !cfg.CookieSecure {
		t.Fatalf("esperaba CookieSecure=true cuando APP_ORIGIN usa https://")
	}

	parsed, err := url.Parse(cfg.DatabaseURL)
	if err != nil {
		t.Fatalf("DATABASE_URL generada no es válida: %v", err)
	}
	pw, ok := parsed.User.Password()
	if !ok || pw != "aB3/x9+kLm==@#%:" {
		t.Fatalf("la contraseña decodificada no coincide: %q", pw)
	}
	if parsed.Host != "postgres:5432" || parsed.Path != "/misiva_prod" {
		t.Fatalf("host/path inesperados: %s%s", parsed.Host, parsed.Path)
	}
}
