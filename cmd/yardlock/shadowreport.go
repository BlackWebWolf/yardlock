package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/app"
	"github.com/BlackWebWolf/yardlock/internal/config"
)

const shadowReportUsage = "usage: yardlock shadow-report [--feed NAME] [--since 168h] [--format md|json]"

func shadowReportCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("shadow-report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	feed := fs.String("feed", "", "feed to report (empty = all feeds)")
	since := fs.Duration("since", 168*time.Hour, "look back this far (0 = all time)")
	format := fs.String("format", "md", "md or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *since < 0 || (*format != "md" && *format != "json") {
		_, _ = fmt.Fprintln(stderr, shadowReportUsage)
		return 2
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "shadow-report:", err)
		return 1
	}
	now := time.Now()
	var from time.Time
	if *since > 0 {
		from = now.Add(-*since)
	}
	rep, err := app.ShadowReport(context.Background(), cfg, *feed, from, now)
	if err == nil && *format == "json" {
		err = rep.JSON(stdout)
	} else if err == nil {
		err = rep.Markdown(stdout)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "shadow-report:", err)
		return 1
	}
	return 0
}
