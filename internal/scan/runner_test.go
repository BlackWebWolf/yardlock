package scan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan/noop"
)

type memSink struct {
	mu sync.Mutex
	vs []SignedVerdict
}

func (m *memSink) SaveVerdict(_ context.Context, v SignedVerdict) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vs = append(m.vs, v)
	return nil
}

type memSource struct {
	v core.Version
	f []core.VersionFile
}

func (m memSource) GetVersionByID(context.Context, core.ID) (core.Version, error)  { return m.v, nil }
func (m memSource) ListFiles(context.Context, core.ID) ([]core.VersionFile, error) { return m.f, nil }

type fakeScanner struct {
	name   string
	format core.Format
	fn     func(ctx context.Context, a core.Artifact) (core.ScanVerdict, error)
	ran    bool
}

func (f *fakeScanner) Name() string               { return f.name }
func (f *fakeScanner) Applies(x core.Format) bool { return x == f.format }
func (f *fakeScanner) Scan(ctx context.Context, a core.Artifact) (core.ScanVerdict, error) {
	f.ran = true
	return f.fn(ctx, a)
}

func setup(t *testing.T, scanners ...core.Scanner) (*Runner, *memSink, ed25519.PublicKey) {
	t.Helper()
	store, err := fs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	info, err := store.Put(context.Background(), "", bytes.NewReader([]byte("payload")))
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sink := &memSink{}
	src := memSource{
		v: core.Version{ID: 7, Ref: core.PackageRef{Format: core.FormatNPM, Name: "x"}, Name: "1.0.0", Digest: info.Digest},
		f: []core.VersionFile{{VersionID: 7, Path: "x.tgz", Digest: info.Digest, Size: info.Size}},
	}
	r := &Runner{Source: src, Blobs: store, Sink: sink, Key: priv, Scanners: scanners, Timeout: 100 * time.Millisecond}
	return r, sink, pub
}

func run(t *testing.T, r *Runner) {
	t.Helper()
	if err := r.Handle(context.Background(), core.Job{Kind: core.JobScan, VersionID: 7}); err != nil {
		t.Fatal(err)
	}
}

func TestNoopVerdictVerifies(t *testing.T) {
	r, sink, pub := setup(t, noop.Scanner{})
	run(t, r)
	if len(sink.vs) != 1 {
		t.Fatalf("stored %d", len(sink.vs))
	}
	v := sink.vs[0]
	if v.Verdict.Status != core.VerdictPass {
		t.Fatalf("status %s", v.Verdict.Status)
	}
	if err := VerifyVerdict(pub, v); err != nil {
		t.Fatal(err)
	}
	v.Verdict.Status = core.VerdictFail
	if VerifyVerdict(pub, v) == nil {
		t.Fatal("tampered verdict verified")
	}
	v.Verdict.Status = core.VerdictPass
	v.Digest = core.Digest("sha256:" + string(bytes.Repeat([]byte("0"), 64)))
	if VerifyVerdict(pub, v) == nil {
		t.Fatal("rebound digest verified")
	}
}

func TestScannerCanReadArtifact(t *testing.T) {
	var got []byte
	s := &fakeScanner{name: "reader", format: core.FormatNPM, fn: func(ctx context.Context, a core.Artifact) (core.ScanVerdict, error) {
		rc, err := a.Open(ctx, a.Files[0])
		if err != nil {
			return core.ScanVerdict{}, err
		}
		defer func() { _ = rc.Close() }()
		got, _ = io.ReadAll(rc)
		return core.ScanVerdict{Status: core.VerdictPass}, nil
	}}
	r, _, _ := setup(t, s)
	run(t, r)
	if string(got) != "payload" {
		t.Fatalf("got %q", got)
	}
}

func TestTimeoutIsNotPass(t *testing.T) {
	s := &fakeScanner{name: "slow", format: core.FormatNPM, fn: func(ctx context.Context, _ core.Artifact) (core.ScanVerdict, error) {
		time.Sleep(time.Second)
		return core.ScanVerdict{Status: core.VerdictPass}, nil
	}}
	r, sink, _ := setup(t, s)
	run(t, r)
	if st := sink.vs[0].Verdict.Status; st != core.VerdictError {
		t.Fatalf("status %s", st)
	}
}

func TestPanicRecovered(t *testing.T) {
	s := &fakeScanner{name: "boom", format: core.FormatNPM, fn: func(context.Context, core.Artifact) (core.ScanVerdict, error) {
		panic("boom")
	}}
	r, sink, _ := setup(t, s, noop.Scanner{})
	run(t, r)
	if st := sink.vs[0].Verdict.Status; st != core.VerdictError {
		t.Fatalf("status %s", st)
	}
}

func TestWorstWins(t *testing.T) {
	mk := func(name string, st core.VerdictStatus) *fakeScanner {
		return &fakeScanner{name: name, format: core.FormatNPM, fn: func(context.Context, core.Artifact) (core.ScanVerdict, error) {
			return core.ScanVerdict{Status: st, Findings: []core.Finding{{ID: name, Severity: core.SeverityHigh}}}, nil
		}}
	}
	r, sink, _ := setup(t, mk("a", core.VerdictWarn), mk("b", core.VerdictFail), mk("c", core.VerdictPass))
	run(t, r)
	v := sink.vs[0].Verdict
	if v.Status != core.VerdictFail || len(v.Findings) != 3 {
		t.Fatalf("got %s with %d findings", v.Status, len(v.Findings))
	}
}

func TestOnlyApplicableScannersRun(t *testing.T) {
	pass := func(context.Context, core.Artifact) (core.ScanVerdict, error) {
		return core.ScanVerdict{Status: core.VerdictPass}, nil
	}
	npm := &fakeScanner{name: "npm", format: core.FormatNPM, fn: pass}
	oci := &fakeScanner{name: "oci", format: core.FormatOCI, fn: pass}
	r, _, _ := setup(t, npm, oci)
	run(t, r)
	if !npm.ran || oci.ran {
		t.Fatalf("npm ran=%v oci ran=%v", npm.ran, oci.ran)
	}
}

func TestNoApplicableScannersIsNotPass(t *testing.T) {
	oci := &fakeScanner{name: "oci", format: core.FormatOCI}
	r, sink, _ := setup(t, oci)
	run(t, r)
	if st := sink.vs[0].Verdict.Status; st == core.VerdictPass {
		t.Fatal("pass without any scanner")
	}
}

func TestParseKey(t *testing.T) {
	if _, err := ParseKey("zz"); err == nil {
		t.Fatal("expected error")
	}
	k, err := ParseKey("0000000000000000000000000000000000000000000000000000000000000001")
	if err != nil || len(k) != ed25519.PrivateKeySize {
		t.Fatalf("k=%d err=%v", len(k), err)
	}
}
