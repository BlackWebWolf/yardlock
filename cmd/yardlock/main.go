package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/app"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/cli"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/server"
)

var version = "dev"

func usage() string {
	names := []string{"version", "serve", "migrate [--print-roles]", "worker --role=scan|jobs", "audit verify|anchor", "shadow-report", "feeds apply|show", "vuln-db update"}
	for _, c := range cli.Commands() {
		names = append(names, c.Name)
	}
	return "usage: yardlock " + strings.Join(names, "|")
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage())
		return 2
	}
	for _, c := range cli.Commands() {
		if args[0] == c.Name {
			return c.Run(context.Background(), args[1:], os.Stdout, os.Stderr)
		}
	}
	var err error
	switch args[0] {
	case "version":
		fmt.Println(version)
		return 0
	case "audit":
		return auditCmd(args[1:], os.Stdout, os.Stderr)
	case "shadow-report":
		return shadowReportCmd(args[1:], os.Stdout, os.Stderr)
	case "feeds":
		return feedsCmd(args[1:], os.Stdout, os.Stderr)
	case "vuln-db":
		return vulnDBCmd(args[1:], os.Stdout, os.Stderr)
	case "serve":
		err = serve()
	case "migrate":
		if len(args) > 1 && args[1] == "--print-roles" {
			return printRoles(os.Stdout, os.Stderr)
		}
		err = migrate()
	case "worker":
		role, perr := parseRole(args[1:], os.Stderr)
		if perr != nil {
			return 2
		}
		err = worker(role)
	default:
		fmt.Fprintln(os.Stderr, usage())
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", args[0], err)
		return 1
	}
	return 0
}

func parseRole(args []string, stderr io.Writer) (config.Role, error) {
	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	role := fs.String("role", "", "scan or jobs")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if r := config.Role(*role); r == config.RoleScan || r == config.RoleJobs {
		return r, nil
	}
	err := fmt.Errorf("--role must be scan or jobs")
	_, _ = fmt.Fprintln(stderr, "worker:", err)
	return "", err
}

func setup() (config.Config, *slog.Logger, error) {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return cfg, nil, err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))
	slog.SetDefault(log)
	return cfg, log, nil
}

func migrate() error {
	cfg, log, err := setup()
	if err != nil {
		return err
	}
	if err := app.Migrate(context.Background(), cfg); err != nil {
		return err
	}
	log.Info("migrations applied")
	return nil
}

// printRoles prints the role SQL `yardlock migrate` runs, for DBAs who manage roles themselves
// (YARDLOCK_DATABASE_MANAGE_ROLES=false): apply it as the schema owner after migrating, then set
// the role passwords out of band.
func printRoles(stdout, stderr io.Writer) int {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "migrate:", err)
		return 1
	}
	r := cfg.DatabaseRoles
	stmts, err := catalog.RoleStatements(catalog.Roles{Gateway: r.Gateway, Jobs: r.Jobs, Scan: r.Scan, Audit: r.Audit}, "public")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "migrate:", err)
		return 1
	}
	for _, s := range stmts {
		_, _ = fmt.Fprintf(stdout, "%s;\n", s)
	}
	return 0
}

func serve() error {
	cfg, log, err := setup()
	if err != nil {
		return err
	}
	ctx := context.Background()
	shutdownTracing, err := server.SetupTracing(ctx)
	if err != nil {
		return fmt.Errorf("tracing: %w", err)
	}
	g, err := app.NewGateway(ctx, cfg, log, app.GatewayOptions{})
	if err != nil {
		return err
	}
	runErr := g.Run(ctx)
	tctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ShutdownTimeout)
	defer cancel()
	if err := shutdownTracing(tctx); err != nil && runErr == nil {
		runErr = err
	}
	return runErr
}

func worker(role config.Role) error {
	cfg, log, err := setup()
	if err != nil {
		return err
	}
	ctx := context.Background()
	w, err := app.NewWorker(ctx, cfg, log, role, app.WorkerOptions{})
	if err != nil {
		return err
	}
	return w.Run(ctx)
}
