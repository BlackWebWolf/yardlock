package vuln

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const maxStderr = 8 << 10

var ErrOutputTooLarge = errors.New("scanner output exceeds limit")

type limitBuf struct {
	buf    bytes.Buffer
	max    int64
	cancel context.CancelFunc
	over   bool
}

func (l *limitBuf) Write(p []byte) (int, error) {
	if int64(l.buf.Len()+len(p)) > l.max {
		l.over = true
		l.cancel()
		return 0, ErrOutputTooLarge
	}
	return l.buf.Write(p)
}

type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > maxStderr {
		t.b = t.b[len(t.b)-maxStderr:]
	}
	return len(p), nil
}

// Result is a finished CLI run.
type Result struct {
	Stdout []byte
	Stderr string
	Exit   int
}

// CleanEnv is the whole environment a scanner CLI sees.
func CleanEnv(home string, extra ...string) []string {
	return append([]string{"PATH=/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + home, "LANG=C"}, extra...)
}

// Run executes bin without a shell in its own process group. A non-zero exit is reported in
// Result.Exit; spawn failure, timeout and output overflow are errors.
func Run(ctx context.Context, bin string, args, env []string, dir string, maxOut int64) (Result, error) {
	path, err := exec.LookPath(bin)
	if err != nil {
		return Result{}, fmt.Errorf("scanner binary %q: %w", bin, err)
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := &limitBuf{max: maxOut, cancel: cancel}
	var errb tail
	cmd := exec.CommandContext(cctx, path, args...)
	cmd.Env = env
	if env == nil {
		cmd.Env = []string{}
	}
	cmd.Dir = dir
	cmd.Stdout = out
	cmd.Stderr = &errb
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	if out.over {
		return Result{}, ErrOutputTooLarge
	}
	if cerr := ctx.Err(); cerr != nil {
		return Result{}, fmt.Errorf("%s: %w", bin, cerr)
	}
	r := Result{Stdout: out.buf.Bytes(), Stderr: strings.TrimSpace(string(errb.b))}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		r.Exit = ee.ExitCode()
	default:
		return Result{}, fmt.Errorf("%s: %w", bin, err)
	}
	return r, nil
}

func ExitError(name string, r Result) error {
	return fmt.Errorf("%s exited with status %d: %s", name, r.Exit, r.Stderr)
}
