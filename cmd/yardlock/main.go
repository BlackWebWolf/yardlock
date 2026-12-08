package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/server"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Println(version)
		return 0
	}
	if len(args) >= 1 && args[0] == "serve" {
		if err := serve(); err != nil {
			fmt.Fprintln(os.Stderr, "serve:", err)
			return 1
		}
		return 0
	}
	if len(args) >= 1 && args[0] == "audit" {
		return auditCmd(args[1:], os.Stdout, os.Stderr)
	}
	fmt.Fprintln(os.Stderr, "usage: yardlock version|serve|audit")
	return 2
}

func serve() error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))
	slog.SetDefault(log)

	ctx := context.Background()
	shutdownTracing, err := server.SetupTracing(ctx)
	if err != nil {
		return fmt.Errorf("tracing: %w", err)
	}
	routes, err := buildAuth(ctx, cfg, log, auth.NewMemTokenStore(), nil)
	if err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	srv := server.New(server.Options{
		Auth:            routes,
		Addr:            cfg.ListenAddr,
		MetricsAddr:     cfg.MetricsAddr,
		RequestTimeout:  cfg.RequestTimeout,
		ShutdownTimeout: cfg.ShutdownTimeout,
		Logger:          log,
	})
	runErr := srv.Run(ctx)
	tctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ShutdownTimeout)
	defer cancel()
	if err := shutdownTracing(tctx); err != nil && runErr == nil {
		runErr = err
	}
	return runErr
}
