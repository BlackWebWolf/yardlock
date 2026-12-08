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

var errOutputTooLarge = errors.New("scanner output exceeds limit")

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
		return 0, errOutputTooLarge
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

type result struct {
	stdout []byte
	stderr string
	exit   int
}

// cleanEnv is the whole environment a scanner CLI sees.
func cleanEnv(home string, extra ...string) []string {
	return append([]string{"PATH=/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + home, "LANG=C"}, extra...)
}

// run executes bin without a shell in its own process group. A non-zero exit is reported in
// result.exit; spawn failure, timeout and output overflow are errors.
func run(ctx context.Context, bin string, args, env []string, dir string, maxOut int64) (result, error) {
	path, err := exec.LookPath(bin)
	if err != nil {
		return result{}, fmt.Errorf("scanner binary %q: %w", bin, err)
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := &limitBuf{max: maxOut, cancel: cancel}
	var errb tail
	cmd := exec.CommandContext(cctx, path, args...)
	cmd.Env = env
	cmd.Dir = dir
	cmd.Stdout = out
	cmd.Stderr = &errb
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	if out.over {
		return result{}, errOutputTooLarge
	}
	if cerr := ctx.Err(); cerr != nil {
		return result{}, fmt.Errorf("%s: %w", bin, cerr)
	}
	r := result{stdout: out.buf.Bytes(), stderr: strings.TrimSpace(string(errb.b))}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		r.exit = ee.ExitCode()
	default:
		return result{}, fmt.Errorf("%s: %w", bin, err)
	}
	return r, nil
}

func exitError(name string, r result) error {
	return fmt.Errorf("%s exited with status %d: %s", name, r.exit, r.stderr)
}
