package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func TestScanLanes(t *testing.T) {
	versions := map[core.ID]core.Version{
		1: {ID: 1, Ref: core.PackageRef{Format: core.FormatNPM}},
		2: {ID: 2, Ref: core.PackageRef{Format: core.FormatOCI}},
		3: {ID: 3, Ref: core.PackageRef{Format: core.FormatTerraform}},
		4: {ID: 4, Ref: core.PackageRef{Format: core.FormatRaw}, Size: 200},
	}
	files := map[core.ID][]core.VersionFile{
		1: {{Size: 10}},
		3: {{Size: 60}, {Size: 60}},
	}
	l := &scanLanes{
		minSize: 100, formats: []core.Format{core.FormatOCI, core.FormatHelm},
		version: func(_ context.Context, id core.ID) (core.Version, error) {
			v, ok := versions[id]
			if !ok {
				return core.Version{}, errors.New("gone")
			}
			return v, nil
		},
		files: func(_ context.Context, id core.ID) ([]core.VersionFile, error) { return files[id], nil },
	}
	for id, want := range map[core.ID]string{1: ScanQueue, 2: ScanLargeQueue, 3: ScanLargeQueue, 4: ScanLargeQueue, 9: ScanQueue} {
		if got := l.queue(t.Context(), id); got != want {
			t.Errorf("version %d: lane %s, want %s", id, got, want)
		}
	}
	if got := (*scanLanes)(nil).queue(t.Context(), 1); got != ScanQueue {
		t.Errorf("no lanes: %s", got)
	}
}

func TestScanSlots(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 2)
	h := scanSlots(1, 50*time.Millisecond, func(context.Context, core.Job) error {
		started <- struct{}{}
		<-release
		return nil
	})
	done := make(chan error, 1)
	go func() { done <- h(t.Context(), core.Job{}) }()
	<-started
	var snooze *river.JobSnoozeError
	if err := h(t.Context(), core.Job{}); !errors.As(err, &snooze) {
		t.Fatalf("second scan with no free slot: %v, want snooze", err)
	}
	second := make(chan error, 1)
	go func() { second <- h(t.Context(), core.Job{}) }()
	time.Sleep(10 * time.Millisecond)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Fatalf("waiting scan after the slot freed: %v", err)
	}
	if len(started) != 1 {
		t.Fatalf("started %d more scans, want the waiting one", len(started))
	}
}
