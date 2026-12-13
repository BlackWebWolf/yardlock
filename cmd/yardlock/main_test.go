package main

import (
	"bytes"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func TestRun(t *testing.T) {
	run := func(args []string) int { return run(args, io.Discard, io.Discard) }
	if got := run([]string{"version"}); got != 0 {
		t.Fatalf("version exit = %d", got)
	}
	if got := run(nil); got != 2 {
		t.Fatalf("no args exit = %d", got)
	}
	if got := run([]string{"migrate", "--print-roles"}); got != 0 {
		t.Fatalf("print-roles exit = %d", got)
	}
	if got := run([]string{"audit", "verify", "--anchors", "--from", "3"}); got != 2 {
		t.Fatalf("--anchors with --from exit = %d", got)
	}
	if got := run([]string{"shadow-report", "--format", "xml"}); got != 2 {
		t.Fatalf("shadow-report bad format exit = %d", got)
	}
	for _, args := range [][]string{{"feeds"}, {"feeds", "apply"}, {"feeds", "show", "--format", "xml"}, {"feeds", "delete"}} {
		if got := run(args); got != 2 {
			t.Fatalf("%v exit = %d", args, got)
		}
	}
}

func TestHelp(t *testing.T) {
	golden := filepath.Join("testdata", "help.golden")
	var want []byte
	for _, arg := range []string{"--help", "-h", "help"} {
		var stdout, stderr bytes.Buffer
		if got := run([]string{arg}, &stdout, &stderr); got != 0 || stderr.Len() != 0 {
			t.Fatalf("%s: exit %d, stderr %q", arg, got, stderr.String())
		}
		if arg == "--help" && *update {
			if err := os.WriteFile(golden, stdout.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if want == nil {
			var err error
			if want, err = os.ReadFile(golden); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(stdout.Bytes(), want) {
			t.Errorf("%s output differs from %s (go test -run TestHelp -update):\n%s", arg, golden, stdout.String())
		}
	}
}

func TestHelpListsEveryCommand(t *testing.T) {
	var out bytes.Buffer
	printHelp(&out)
	for _, c := range append(operatorCommands(), clientCommands()...) {
		if !strings.Contains(out.String(), "\n  "+c.name) {
			t.Errorf("help does not list %s", c.name)
		}
	}
}

func TestUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if got := run([]string{"frobnicate"}, &stdout, &stderr); got != 2 {
		t.Fatalf("exit = %d", got)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), `unknown command "frobnicate"`) || !strings.Contains(stderr.String(), "Usage: yardlock") {
		t.Fatalf("stdout %q stderr %q", stdout.String(), stderr.String())
	}
}
