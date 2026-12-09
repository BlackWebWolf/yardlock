package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/scan/vuln"
)

const vulnDBUsage = "usage: yardlock vuln-db update [--cache-dir DIR] [--scanners trivy,osv]"

// vulnDBCmd downloads the offline trivy/osv databases into the scan cache. Only for hosts that may reach the
// upstream DBs (the local stack); clusters seed the cache from the signed vuln-db artifact instead.
func vulnDBCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || args[0] != "update" {
		_, _ = fmt.Fprintln(stderr, vulnDBUsage)
		return 2
	}
	fs := flag.NewFlagSet("vuln-db update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cache := fs.String("cache-dir", os.Getenv("YARDLOCK_VULN_CACHE_DIR"), "offline database directory")
	scanners := fs.String("scanners", "trivy,osv", "databases to download")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *cache == "" {
		_, _ = fmt.Fprintln(stderr, vulnDBUsage)
		return 2
	}
	bin := func(env, def string) string {
		if v := os.Getenv(env); v != "" {
			return v
		}
		return def
	}
	ctx := context.Background()
	for _, name := range strings.Split(*scanners, ",") {
		var err error
		switch name {
		case "trivy":
			var t *vuln.Trivy
			if t, err = vuln.NewTrivy(vuln.Config{Binary: bin("YARDLOCK_TRIVY_BINARY", "trivy"), CacheDir: *cache}); err == nil {
				err = t.UpdateDB(ctx)
			}
		case "osv":
			var o *vuln.OSV
			if o, err = vuln.NewOSV(vuln.Config{Binary: bin("YARDLOCK_OSV_BINARY", "osv-scanner"), CacheDir: *cache}); err == nil {
				err = o.UpdateDB(ctx)
			}
		default:
			err = fmt.Errorf("unknown scanner %q (want trivy or osv)", name)
		}
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "vuln-db: %s: %v\n", name, err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "vuln-db: %s database updated in %s\n", name, *cache)
	}
	return 0
}
