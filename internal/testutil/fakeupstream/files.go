package fakeupstream

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

const FileName = "tool-1.0.0-linux-amd64"

// Files serves a binary plus its .sha256 file. The checksum file always
// describes the original bytes.
type Files struct {
	Server   *httptest.Server
	URL      string
	Tampered switches
	// Downloads counts GETs of the binary.
	Downloads atomic.Int64
	dir       string
	tb        testing.TB
}

func NewFiles(tb testing.TB) *Files {
	tb.Helper()
	f := &Files{dir: fixtureDir("files"), tb: tb}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /"+FileName, func(w http.ResponseWriter, r *http.Request) {
		f.Downloads.Add(1)
		b := readFixture(tb, f.dir, FileName)
		if f.Tampered.on(FileName) {
			b = tamper(b)
		}
		_, _ = w.Write(b)
	})
	mux.HandleFunc("GET /"+FileName+".sha256", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(readFixture(tb, f.dir, FileName+".sha256"))
	})
	f.Server = httptest.NewServer(mux)
	f.URL = f.Server.URL
	tb.Cleanup(f.Server.Close)
	return f
}

func (f *Files) SetTampered(on bool) { f.Tampered.set(FileName, on) }
