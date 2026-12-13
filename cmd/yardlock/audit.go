package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/app"
	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/config"
)

const auditUsage = "usage: yardlock audit verify [--from N] [--to N] [--anchors] | yardlock audit anchor"

func auditCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || (args[0] != "verify" && args[0] != "anchor") {
		_, _ = fmt.Fprintln(stderr, auditUsage)
		return 2
	}
	fs := flag.NewFlagSet("audit "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	from := fs.Int64("from", 1, "first seq to verify")
	to := fs.Int64("to", 0, "last seq to verify (0 = head)")
	anchors := fs.Bool("anchors", false, "verify the whole chain against the signed anchors in the blob store")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *anchors && (*from != 1 || *to != 0) {
		_, _ = fmt.Fprintln(stderr, "audit verify: --anchors always verifies the whole chain")
		return 2
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "audit %s: %v\n", args[0], err)
		return 1
	}
	ctx := context.Background()
	if args[0] == "anchor" {
		a, wrote, err := app.AuditAnchor(ctx, cfg, time.Now())
		if err != nil {
			return auditFail(stderr, "anchor", err)
		}
		if wrote {
			_, _ = fmt.Fprintf(stdout, "anchored seq %d as %s\n", a.Seq, audit.AnchorPrefix+a.Name())
		} else if a.Seq > 0 {
			_, _ = fmt.Fprintf(stdout, "head already anchored at seq %d\n", a.Seq)
		} else {
			_, _ = fmt.Fprintln(stdout, "audit log empty, nothing to anchor")
		}
		return 0
	}
	rep, err := app.AuditVerify(ctx, cfg, *from, *to, *anchors)
	if err != nil {
		return auditFail(stderr, "verify", err)
	}
	if *anchors {
		_, _ = fmt.Fprintf(stdout, "audit chain ok: head %d, %d anchors, anchored to seq %d\n", rep.Head, rep.Anchors, rep.AnchoredTo)
		return 0
	}
	_, _ = fmt.Fprintln(stdout, "audit chain ok")
	return 0
}

func auditFail(stderr io.Writer, cmd string, err error) int {
	var be *audit.BrokenError
	if errors.As(err, &be) {
		_, _ = fmt.Fprintf(stderr, "audit chain broken at seq %d: %s\n", be.Seq, be.Reason)
	} else {
		_, _ = fmt.Fprintf(stderr, "audit %s: %v\n", cmd, err)
	}
	return 1
}
