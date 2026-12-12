package vuln

import (
	"context"
	"strings"
	"testing"
)

func TestRunNeverInheritsEnvironment(t *testing.T) {
	t.Setenv("YARDLOCK_SCAN_KEY", "must-not-leak")
	for _, env := range [][]string{nil, CleanEnv(t.TempDir())} {
		r, err := Run(context.Background(), "env", nil, env, t.TempDir(), 1<<16)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(r.Stdout), "must-not-leak") {
			t.Fatalf("scanner saw the worker environment: %s", r.Stdout)
		}
	}
}
