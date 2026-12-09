package queue

import (
	"testing"
	"time"
)

func TestJobTimeoutOption(t *testing.T) {
	c := config{jobTimeout: DefaultJobTimeout}
	if c.jobTimeout < 10*time.Minute {
		t.Fatalf("default job timeout %s is too short for image fetches", c.jobTimeout)
	}
	WithJobTimeout(time.Hour)(&c)
	if c.jobTimeout != time.Hour {
		t.Fatalf("got %s", c.jobTimeout)
	}
}
