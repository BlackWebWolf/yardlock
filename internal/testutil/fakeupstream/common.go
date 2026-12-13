package fakeupstream

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func fixtureDir(sub string) string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "testdata", "upstream", sub)
}

func readFixture(tb testing.TB, parts ...string) []byte {
	tb.Helper()
	b, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		tb.Fatalf("fixture (run go generate ./internal/testutil/fakeupstream): %v", err)
	}
	return b
}

// switches records which versions are served with tampered bytes.
type switches struct {
	mu sync.Mutex
	m  map[string]bool
}

func (s *switches) set(version string, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]bool{}
	}
	s.m[version] = on
}

func (s *switches) on(version string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[version]
}

func tamper(b []byte) []byte {
	return append(append([]byte{}, b...), []byte("\ntampered")...)
}
