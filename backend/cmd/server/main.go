package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zegirulabs/misiva/backend/internal/config"
	"github.com/zegirulabs/misiva/backend/internal/server"
	"github.com/zegirulabs/misiva/backend/internal/store"
)

func main() {
	healthProbe := flag.Bool("healthcheck", false, "Ejecuta sonda HTTP local contra /healthz y termina con código 0 o 1")
	flag.Parse()

	cfg := config.Load()

	if *healthProbe {
		if err := runHealthProbe(cfg.Port); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}

	st, err := openStoreWithRetry(cfg)
	if err != nil {
		log.Fatalf("[misiva-go] Error iniciando almacenamiento (%s -> %s): %v", cfg.DBDriver, describeDatabaseURL(cfg.DatabaseURL), err)
	}
	defer func() { _ = st.Close() }()

	srv := server.New(cfg, st)
	httpSrv := &http.Server{
		Addr:              cfg.Addr(),
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		if cfg.DBDriver == "sqlite" {
			log.Printf("[misiva-go] Servidor escuchando en http://%s (DB: sqlite -> %s)", cfg.Addr(), cfg.SQLitePath)
		} else {
			log.Printf("[misiva-go] Servidor escuchando en http://%s (DB: postgres)", cfg.Addr())
		}
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[misiva-go] Error crítico en HTTP: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	log.Println("[misiva-go] Apagando servidor de forma ordenada…")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		log.Printf("[misiva-go] Error al cerrar conexiones: %v", err)
	}
}

// openStoreWithRetry reintenta la conexión inicial con backoff. En orquestadores
// (Docker Compose, Coolify) la red o PostgreSQL pueden tardar unos segundos más
// que el healthcheck en aceptar conexiones externas; sin reintento el proceso
// moría al instante y el contenedor quedaba "unhealthy".
// DB_CONNECT_TIMEOUT (segundos, por defecto 90) limita la espera total.
func openStoreWithRetry(cfg config.Config) (*store.SQLStore, error) {
	total := 90 * time.Second
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("DB_CONNECT_TIMEOUT"))); err == nil && v > 0 {
		total = time.Duration(v) * time.Second
	}
	deadline := time.Now().Add(total)
	wait := time.Second

	for attempt := 1; ; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		st, err := store.Open(ctx, cfg.DBDriver, cfg.DatabaseURL, cfg.SQLitePath)
		cancel()
		if err == nil {
			if attempt > 1 {
				log.Printf("[misiva-go] Base de datos disponible tras %d intentos", attempt)
			}
			return st, nil
		}
		if cfg.DBDriver != "postgres" || time.Now().Add(wait).After(deadline) {
			return nil, err
		}
		log.Printf("[misiva-go] Intento %d: base de datos no disponible (%s): %v — reintentando en %s",
			attempt, describeDatabaseURL(cfg.DatabaseURL), err, wait)
		time.Sleep(wait)
		if wait < 8*time.Second {
			wait *= 2
		}
	}
}

// describeDatabaseURL devuelve usuario@host:puerto/db sin la contraseña, para logs.
func describeDatabaseURL(raw string) string {
	if raw == "" {
		return "sin DATABASE_URL"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "DATABASE_URL inválida"
	}
	user := ""
	if u.User != nil {
		user = u.User.Username() + "@"
	}
	return user + u.Host + u.Path
}

func runHealthProbe(port string) error {
	client := &http.Client{Timeout: 3 * time.Second}
	target := "http://" + net.JoinHostPort("127.0.0.1", port) + "/healthz"
	resp, err := client.Get(target)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("estado no saludable")
	}
	return nil
}
