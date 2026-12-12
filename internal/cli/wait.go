package cli

import (
	"context"
	"flag"
	"fmt"
	"slices"
	"time"
)

const defaultWait = 30 * time.Minute

// waitFlag is --wait (default timeout) or --wait=DURATION.
type waitFlag struct {
	on bool
	d  time.Duration
}

func (w *waitFlag) IsBoolFlag() bool { return true }

func (w *waitFlag) String() string {
	if !w.on {
		return ""
	}
	return w.d.String()
}

func (w *waitFlag) Set(v string) error {
	switch v {
	case "true":
		w.on, w.d = true, defaultWait
		return nil
	case "false":
		w.on = false
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fmt.Errorf("invalid duration %q", v)
	}
	w.on, w.d = true, d
	return nil
}

func decisionFlags(o *opts, fs *flag.FlagSet) {
	fs.BoolVar(&o.exitCode, "exit-code", false, "exit 8 while undecided, 9 when decided but not installable, 0 only when approved")
	fs.Var(&o.wait, "wait", "poll until decided; --wait=DURATION sets the timeout (default 30m; exit 8 on timeout)")
}

var errWaitTimeout = fmt.Errorf("timed out")

// poll calls check until it reports done or the --wait timeout passes.
func (r *runner) poll(ctx context.Context, check func(ctx context.Context) (bool, error)) error {
	ctx, cancel := context.WithTimeout(ctx, r.o.wait.d)
	defer cancel()
	for {
		done, err := check(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return errWaitTimeout
			}
			return err
		}
		if done {
			return nil
		}
		t := time.NewTimer(r.env.PollInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return errWaitTimeout
		case <-t.C:
		}
	}
}

// waitTimeout reports a --wait that ran out; the command exits ExitPending.
func (r *runner) waitTimeout(what string) error {
	_, _ = fmt.Fprintf(r.errw, "%s: still undecided after %s\n", what, r.o.wait.d)
	return exitError{ExitPending}
}

func (rq request) pending() bool {
	if rq.Outcome != nil {
		return rq.Outcome.State == "scanning" || rq.Outcome.State == "in_review"
	}
	return rq.Status != "decided" && rq.Status != "cancelled"
}

func (rq request) approved() bool {
	if rq.Outcome != nil {
		return rq.Outcome.State == "approved"
	}
	return rq.Status == "decided" && !slices.ContainsFunc(rq.Items, func(it requestItem) bool { return it.Status != "approved" })
}

// requestsExit is the --exit-code result for requests: any decided and not approved wins over undecided.
func requestsExit(rqs []request) int {
	code := ExitOK
	for _, rq := range rqs {
		switch {
		case rq.pending():
			code = ExitPending
		case !rq.approved():
			return ExitNotInstallable
		}
	}
	return code
}

// feedStatesExit is the --exit-code result for why: per-feed states of the version.
func feedStatesExit(states []string) int {
	code := ExitOK
	for _, s := range states {
		switch s {
		case "approved":
		case "pending":
			code = ExitPending
		default:
			return ExitNotInstallable
		}
	}
	return code
}
