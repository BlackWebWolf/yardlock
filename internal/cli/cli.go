// Package cli implements the user-facing yardlock commands that talk to a server over the management API.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Exit codes, one per error class.
const (
	ExitOK       = 0
	ExitFailure  = 1 // generic failure; diff: entries missing
	ExitUsage    = 2
	ExitAuth     = 3
	ExitNotFound = 4
	ExitInvalid  = 5
	ExitConflict = 6
	ExitServer   = 7
	// --exit-code: the version or request is still undecided (scanning, in review, held).
	ExitPending = 8
	// --exit-code: decided and not installable (rejected, revoked, expired, partly approved, never requested).
	ExitNotInstallable = 9
)

// Command is one top-level subcommand.
type Command struct {
	Name    string
	Summary string
	Run     func(ctx context.Context, args []string, stdout, stderr io.Writer) int
}

// Env injects the process environment and HTTP client; the zero value uses os.Getenv and a 60s-timeout client.
type Env struct {
	Getenv func(string) string
	HTTP   *http.Client
	Now    func() time.Time
	Stdin  io.Reader // yardlock mcp reads requests from it; nil = os.Stdin
	// PollInterval is how often --wait asks the server again; zero = 5s.
	PollInterval time.Duration
}

// Commands returns every CLI command wired to the process environment.
func Commands() []Command { return Env{}.Commands() }

func (e Env) Commands() []Command {
	if e.Getenv == nil {
		e.Getenv = os.Getenv
	}
	if e.HTTP == nil {
		e.HTTP = &http.Client{Timeout: 60 * time.Second}
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.Stdin == nil {
		e.Stdin = os.Stdin
	}
	if e.PollInterval <= 0 {
		e.PollInterval = 5 * time.Second
	}
	var cmds []Command
	for _, s := range []spec{requestSpec, statusSpec, approveSpec, rejectSpec, promoteSpec, revokeSpec, acceptRiskSpec,
		diffSpec, exportSpec, sbomSpec, whereUsedSpec, changesSpec, seedSpec, whySpec, setupSpec, meSpec, mcpSpec} {
		cmds = append(cmds, e.command(s))
	}
	return cmds
}

type spec struct {
	name, summary, usage string
	flags                func(o *opts, fs *flag.FlagSet)
	run                  func(ctx context.Context, r *runner, pos []string) error
}

// opts holds flag values shared across commands plus command-specific ones.
type opts struct {
	url, token string
	json       bool

	feeds, items, repos stringList
	reason, expires, to string
	finding             string
	format              string
	target, pkg, ver    string
	all                 bool
	pods, tools         string
	dryRun              bool
	readOnly            bool
	rng, since, until   string
	exitCode, findings  bool
	overrideScans       bool
	wait                waitFlag
	write, modules      bool
	dir, ca             string
}

type runner struct {
	env    Env
	o      *opts
	out    io.Writer
	errw   io.Writer
	client *client
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, a ...any) error { return usageError{fmt.Sprintf(format, a...)} }

// exitError ends the command with a code and no further message.
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit %d", e.code) }

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	for p := range strings.SplitSeq(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

func (e Env) command(s spec) Command {
	return Command{Name: s.name, Summary: s.summary, Run: func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
		o := &opts{dryRun: true}
		fs := flag.NewFlagSet("yardlock "+s.name, flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.Usage = func() {
			_, _ = fmt.Fprintf(stderr, "usage: yardlock %s %s\n\nflags:\n", s.name, s.usage)
			fs.PrintDefaults()
		}
		fs.StringVar(&o.url, "url", "", "server base URL (default $YARDLOCK_URL)")
		fs.StringVar(&o.token, "token", "", "API token (default $YARDLOCK_TOKEN)")
		fs.BoolVar(&o.json, "json", false, "machine-readable JSON output")
		if s.flags != nil {
			s.flags(o, fs)
		}
		pos, err := parseInterspersed(fs, args)
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		if err != nil {
			return ExitUsage
		}
		if o.url == "" {
			o.url = e.Getenv("YARDLOCK_URL")
		}
		if o.token == "" {
			o.token = e.Getenv("YARDLOCK_TOKEN")
		}
		r := &runner{env: e, o: o, out: stdout, errw: stderr}
		err = s.run(ctx, r, pos)
		if err == nil {
			return ExitOK
		}
		var ee exitError
		if errors.As(err, &ee) {
			return ee.code
		}
		msg := r.redact(err.Error())
		var ue usageError
		if errors.As(err, &ue) {
			_, _ = fmt.Fprintf(stderr, "yardlock %s: %s\nusage: yardlock %s %s\n", s.name, msg, s.name, s.usage)
			return ExitUsage
		}
		_, _ = fmt.Fprintf(stderr, "yardlock %s: %s\n", s.name, msg)
		return exitCode(err)
	}}
}

// parseInterspersed allows flags before and after positional arguments.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func (r *runner) redact(s string) string {
	if r.o.token != "" {
		s = strings.ReplaceAll(s, r.o.token, "[redacted]")
	}
	return s
}
