package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/scan/vuln"
)

const vulnDBUsage = "usage: yardlock vuln-db update [--cache-dir DIR] [--scanners NAME,...]"

// vulnDBCmd downloads the offline databases of the checks that have one into the scan cache. Without --scanners it
// updates those of YARDLOCK_SCANNERS, or every such check when that is unset. Only for hosts that may reach the
// upstream DBs (the local stack, the chart's vulnDbUpdate job); clusters may seed the cache from the signed vuln-db
// artifact instead.
func vulnDBCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || args[0] != "update" {
		_, _ = fmt.Fprintln(stderr, vulnDBUsage)
		return 2
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "vuln-db: %v\n", err)
		return 1
	}
	reg := cfg.Registry()
	fs := flag.NewFlagSet("vuln-db update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cache := fs.String("cache-dir", cfg.Setting(vuln.SettingCacheDir), "offline database directory")
	scanners := fs.String("scanners", "", "checks whose databases to download (default: YARDLOCK_SCANNERS, else all)")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *cache == "" {
		_, _ = fmt.Fprintln(stderr, vulnDBUsage)
		return 2
	}
	var names []string
	switch {
	case *scanners != "":
		names = strings.Split(*scanners, ",")
	case len(cfg.Scanners) > 0:
		names = reg.Updatable(cfg.Scanners)
	default:
		names = reg.Updatable(reg.Names())
	}
	deps := check.Deps{Getenv: os.Getenv, Setting: func(k string) string {
		if k == vuln.SettingCacheDir {
			return *cache
		}
		return cfg.Setting(k)
	}}
	ctx := context.Background()
	for _, name := range names {
		if err := reg.UpdateDB(ctx, name, deps); err != nil {
			_, _ = fmt.Fprintf(stderr, "vuln-db: %s: %v\n", name, err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "vuln-db: %s database updated in %s\n", name, *cache)
	}
	if len(names) == 0 {
		_, _ = fmt.Fprintln(stdout, "vuln-db: no configured check has an offline database")
	}
	return 0
}
