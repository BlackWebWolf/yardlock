//go:build devidp

// Command devidp is the local stack's development OIDC provider and secret generator. Dev only: never
// part of a release image or the yardlock binary.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/devidp"
)

const usage = "usage: devidp serve | healthcheck | gen-secrets < users.json > secrets.tar | sync-users < secrets.tar > secrets.tar (users.json in DEVIDP_USERS_JSON)"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve()
	case "healthcheck":
		err = healthcheck()
	case "gen-secrets":
		err = genSecrets(os.Stdin, os.Stdout)
	case "sync-users":
		err = syncUsers([]byte(os.Getenv("DEVIDP_USERS_JSON")), os.Stdin, os.Stdout)
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "devidp %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func listenAddr() string {
	if a := os.Getenv("DEVIDP_LISTEN"); a != "" {
		return a
	}
	return ":9000"
}

func serve() error {
	path := os.Getenv("DEVIDP_CONFIG")
	if path == "" {
		return errors.New("DEVIDP_CONFIG is required")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cfg devidp.Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	p, err := devidp.New(cfg)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	srv := &http.Server{Addr: listenAddr(), Handler: mount(p.Handler(), os.Getenv("DEVIDP_BASE_PATH")), ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("devidp listening", "addr", srv.Addr, "issuer", cfg.Issuer, "users", len(cfg.Users))
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// mount serves h under base (e.g. /idp) for ingresses that cannot strip a prefix; /healthz stays at the root.
func mount(h http.Handler, base string) http.Handler {
	base = strings.TrimRight(base, "/")
	if base == "" {
		return h
	}
	m := http.NewServeMux()
	m.Handle(base+"/", http.StripPrefix(base, h))
	m.Handle("GET /healthz", h)
	return m
}

func healthcheck() error {
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://127.0.0.1" + listenAddr() + "/healthz")
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}
