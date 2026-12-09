package main

import "testing"

func TestRun(t *testing.T) {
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
