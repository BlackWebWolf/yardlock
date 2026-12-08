package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
)

func auditCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || args[0] != "verify" {
		_, _ = fmt.Fprintln(stderr, "usage: yardlock audit verify [--from N] [--to N]")
		return 2
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	from := fs.Int64("from", 1, "first seq to verify")
	to := fs.Int64("to", 0, "last seq to verify (0 = head)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	dsn := os.Getenv("YARDLOCK_DATABASE_DSN")
	if dsn == "" {
		_, _ = fmt.Fprintln(stderr, "audit verify: YARDLOCK_DATABASE_DSN is not set")
		return 1
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "audit verify:", err)
		return 1
	}
	defer pool.Close()
	if err := audit.New(pool).Verify(ctx, *from, *to); err != nil {
		var be *audit.BrokenError
		if errors.As(err, &be) {
			_, _ = fmt.Fprintf(stderr, "audit chain broken at seq %d: %s\n", be.Seq, be.Reason)
		} else {
			_, _ = fmt.Fprintln(stderr, "audit verify:", err)
		}
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "audit chain ok")
	return 0
}
