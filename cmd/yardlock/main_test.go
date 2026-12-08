package main

import "testing"

func TestRun(t *testing.T) {
	if got := run([]string{"version"}); got != 0 {
		t.Fatalf("version exit = %d", got)
	}
	if got := run(nil); got != 2 {
		t.Fatalf("no args exit = %d", got)
	}
}
