package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime/debug"

	"github.com/BlackWebWolf/yardlock/internal/app"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/cli"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/procguard"
	"github.com/BlackWebWolf/yardlock/internal/telemetry"
)

// version is set with -ldflags "-X main.version=<tag>" by release builds; a "go install ...@<version>" build reports
// the module version instead.
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		version = bi.Main.Version
	}
}

// command is one top-level subcommand; help holds its help lines as {usage, summary}.
type command struct {
	name string
	help [][2]string
	run  func(args []string, stdout, stderr io.Writer) int
}

func operatorCommands() []command {
	return []command{
		{"serve", [][2]string{{"serve", "run the gateway: package endpoints, API and web UI"}}, func(_ []string, _, stderr io.Writer) int {
			return result(stderr, "serve", serve())
		}},
		{"migrate", [][2]string{
			{"migrate", "apply database migrations and create the runtime roles"},
			{"migrate --print-roles", "print the role SQL instead, for DBAs who manage roles themselves"},
		}, func(args []string, stdout, stderr io.Writer) int {
			if len(args) > 0 && args[0] == "--print-roles" {
				return printRoles(stdout, stderr)
			}
			return result(stderr, "migrate", migrate())
		}},
		{"worker", [][2]string{
			{"worker --role=scan", "run the scan worker"},
			{"worker --role=jobs", "run the jobs worker: evaluation, expiry, promotion, rechecks, notifications"},
		}, func(args []string, _, stderr io.Writer) int {
			role, err := parseRole(args, stderr)
			if err != nil {
				return 2
			}
			return result(stderr, "worker", worker(role))
		}},
		{"audit", [][2]string{
			{"audit verify", "verify the audit log hash chain (--from N, --to N, --anchors)"},
			{"audit anchor", "sign the audit chain head and store it in the blob store"},
		}, auditCmd},
		{"feeds", [][2]string{
			{"feeds apply --file FILE", "apply a feeds file to the database (--dry-run, --prune)"},
			{"feeds show", "print the stored feeds (--format yaml|json)"},
		}, feedsCmd},
		{"shadow-report", [][2]string{{"shadow-report", "report what shadow-mode feeds would have blocked (--feed, --since, --format)"}}, shadowReportCmd},
		{"vuln-db", [][2]string{{"vuln-db update", "download the offline vulnerability databases into the scan cache"}}, vulnDBCmd},
		{"version", [][2]string{{"version", "print the version"}}, func(_ []string, stdout, _ io.Writer) int {
			_, _ = fmt.Fprintln(stdout, version)
			return 0
		}},
		{"help", [][2]string{{"help", "show this help"}}, func(_ []string, stdout, _ io.Writer) int {
			printHelp(stdout)
			return 0
		}},
	}
}

func clientCommands() []command {
	var out []command
	for _, c := range cli.Commands() {
		out = append(out, command{c.Name, [][2]string{{c.Name, c.Summary}}, func(args []string, stdout, stderr io.Writer) int {
			return c.Run(context.Background(), args, stdout, stderr)
		}})
	}
	return out
}

func result(stderr io.Writer, name string, err error) int {
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 1
	}
	return 0
}

func printHelp(w io.Writer) {
	groups := []struct {
		title string
		cmds  []command
	}{
		{"Server and operator commands (configured by YARDLOCK_* variables, see docs/configuration.md):", operatorCommands()},
		{"Client commands (server from --url or YARDLOCK_URL, token from --token or YARDLOCK_TOKEN; --help for flags):", clientCommands()},
	}
	width := 0
	for _, g := range groups {
		for _, c := range g.cmds {
			for _, h := range c.help {
				width = max(width, len(h[0]))
			}
		}
	}
	_, _ = fmt.Fprint(w, "yardlock: approval-gated package gateway\n\nUsage: yardlock <command> [arguments]\n")
	for _, g := range groups {
		_, _ = fmt.Fprintf(w, "\n%s\n", g.title)
		for _, c := range g.cmds {
			for _, h := range c.help {
				_, _ = fmt.Fprintf(w, "  %-*s  %s\n", width, h[0], h[1])
			}
		}
	}
}

func main() {
	// Before anything can start a child: the scan worker and vuln-db run scanner CLIs on hostile input.
	if err := procguard.Protect(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "yardlock:", err)
		os.Exit(1)
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stderr)
		return 2
	}
	if args[0] == "--help" || args[0] == "-h" {
		printHelp(stdout)
		return 0
	}
	for _, c := range append(clientCommands(), operatorCommands()...) {
		if args[0] == c.name {
			return c.run(args[1:], stdout, stderr)
		}
	}
	_, _ = fmt.Fprintf(stderr, "yardlock: unknown command %q\n\n", args[0])
	printHelp(stderr)
	return 2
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
	log := slog.New(telemetry.LogHandler(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel})))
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
	tel, err := setupTelemetry(ctx, config.RoleServe)
	if err != nil {
		return err
	}
	g, err := app.NewGateway(ctx, cfg, log, app.GatewayOptions{Options: app.Options{Telemetry: tel}})
	if err != nil {
		return errors.Join(err, flushTelemetry(tel, cfg))
	}
	return errors.Join(g.Run(ctx), flushTelemetry(tel, cfg))
}

// setupTelemetry installs the process metrics and traces: Prometheus on YARDLOCK_METRICS_ADDR always, OTLP push
// when OTEL_EXPORTER_OTLP_ENDPOINT is set.
func setupTelemetry(ctx context.Context, role config.Role) (*telemetry.Provider, error) {
	tel, err := telemetry.Setup(ctx, telemetry.Options{Role: string(role), Version: version, Global: true})
	if err != nil {
		return nil, fmt.Errorf("telemetry: %w", err)
	}
	return tel, nil
}

// flushTelemetry sends what the OTLP exporters still hold before the process exits.
func flushTelemetry(tel *telemetry.Provider, cfg config.Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	if err := tel.Shutdown(ctx); err != nil {
		return fmt.Errorf("telemetry flush: %w", err)
	}
	return nil
}

func worker(role config.Role) error {
	cfg, log, err := setup()
	if err != nil {
		return err
	}
	ctx := context.Background()
	tel, err := setupTelemetry(ctx, role)
	if err != nil {
		return err
	}
	w, err := app.NewWorker(ctx, cfg, log, role, app.WorkerOptions{Options: app.Options{Telemetry: tel}})
	if err != nil {
		return errors.Join(err, flushTelemetry(tel, cfg))
	}
	return errors.Join(w.Run(ctx), flushTelemetry(tel, cfg))
}
