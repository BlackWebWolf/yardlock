package procguard

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

const secret = "procguard-test-secret"

// TestMain doubles as the helper processes: "parent" optionally protects itself and starts "child",
// which reads the parent's environment the way a compromised scanner would.
func TestMain(m *testing.M) {
	switch os.Getenv("PROCGUARD_HELPER") {
	case "parent":
		if os.Getenv("PROCGUARD_PROTECT") == "1" {
			if err := Protect(); err != nil {
				_, _ = os.Stdout.WriteString("protect: " + err.Error())
				os.Exit(1)
			}
		}
		cmd := exec.Command(os.Args[0])
		cmd.Env = []string{"PROCGUARD_HELPER=child", "PROCGUARD_PARENT=" + strconv.Itoa(os.Getpid())}
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	case "child":
		b, err := os.ReadFile("/proc/" + os.Getenv("PROCGUARD_PARENT") + "/environ")
		if err != nil {
			_, _ = os.Stdout.WriteString("denied")
		} else {
			_, _ = os.Stdout.Write(b)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func childSees(t *testing.T, protect bool) string {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = []string{"PROCGUARD_HELPER=parent", "PROCGUARD_SECRET=" + secret}
	if protect {
		cmd.Env = append(cmd.Env, "PROCGUARD_PROTECT=1")
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helper: %v: %s", err, out)
	}
	return string(out)
}

func TestProtectHidesEnvironmentFromChildren(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may hold CAP_SYS_PTRACE")
	}
	if !strings.Contains(childSees(t, false), secret) {
		t.Fatal("control: an unprotected parent's environment should be readable by its child")
	}
	if got := childSees(t, true); got != "denied" {
		t.Fatalf("child of a protected parent read %q", got)
	}
}
