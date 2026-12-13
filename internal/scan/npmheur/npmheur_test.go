package npmheur

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type entry struct{ name, body string }

func tgz(t *testing.T, es ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range es {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func manifest(scripts string) entry {
	return entry{"package/package.json", `{"name":"x","scripts":{` + scripts + `}}`}
}

func artifact(name, version string, data []byte) core.Artifact {
	return core.Artifact{
		Version: core.Version{Ref: core.PackageRef{Format: core.FormatNPM, Name: name}, Name: version},
		Files:   []core.VersionFile{{Path: "x.tgz"}},
		Open: func(context.Context, core.VersionFile) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(data)), nil
		},
	}
}

type prevLoader struct{ p *PreviousArtifact }

func (l prevLoader) Previous(context.Context, core.Artifact) (*PreviousArtifact, error) {
	return l.p, nil
}

func prevOf(version string, data []byte) prevLoader {
	return prevLoader{&PreviousArtifact{
		Version: core.Version{Name: version},
		Open:    func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil },
	}}
}

type packSrc struct{ raw string }

func (p packSrc) Packument(context.Context, string) ([]byte, error) { return []byte(p.raw), nil }

func ids(v core.ScanVerdict) map[string]core.Severity {
	m := map[string]core.Severity{}
	for _, f := range v.Findings {
		m[f.ID] = max(m[f.ID], f.Severity)
	}
	return m
}

func scan(t *testing.T, cfg Config, a core.Artifact) core.ScanVerdict {
	t.Helper()
	v, err := New(cfg).Scan(t.Context(), a)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func randBlob(n int) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	r := rand.New(rand.NewPCG(1, 2))
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[r.IntN(len(alpha))]
	}
	return string(b)
}

func TestInstallScripts(t *testing.T) {
	old := tgz(t, manifest(`"test":"jest"`), entry{"package/index.js", "module.exports = 1\n"})
	cur := tgz(t, manifest(`"postinstall":"node setup.js"`), entry{"package/index.js", "module.exports = 1\n"})

	v := scan(t, Config{Previous: prevOf("1.0.0", old)}, artifact("somepkg", "1.0.1", cur))
	if got := ids(v)["npm-install-script-new"]; got != core.SeverityHigh {
		t.Fatalf("new install script: %v", v.Findings)
	}
	if v.Status != core.VerdictWarn {
		t.Fatalf("status %s", v.Status)
	}

	v = scan(t, Config{}, artifact("somepkg", "1.0.1", cur))
	if got := ids(v)["npm-install-script"]; got != core.SeverityMedium || v.Status != core.VerdictPass {
		t.Fatalf("no previous: %v %s", v.Findings, v.Status)
	}

	v = scan(t, Config{Previous: prevOf("1.0.0", cur)}, artifact("somepkg", "1.0.1", cur))
	if got := ids(v)["npm-install-script-existing"]; got != core.SeverityLow || v.Status != core.VerdictPass {
		t.Fatalf("unchanged script: %v", v.Findings)
	}
}

func TestCapabilitiesFlagged(t *testing.T) {
	base := tgz(t, manifest(``), entry{"package/index.js", "module.exports = 1\n"})
	blob := randBlob(2000)
	cases := map[string]string{
		"npm-child-process":  "const cp = require('child_process');\n",
		"npm-eval":           "\n\neval(x)\n",
		"npm-network":        "const https = require(\"node:https\")\n",
		"npm-env-bulk":       "send(JSON.stringify(process.env))\n",
		"npm-sensitive-file": "fs.readFileSync(os.homedir() + '/.npmrc')\n",
		"npm-base64-exec":    "const p = Buffer.from(s, 'base64').toString()\nconst q = 1\neval(p)\n",
		"npm-obfuscated":     "var a = '" + blob + "';\n",
	}
	for id, src := range cases {
		cur := tgz(t, manifest(``), entry{"package/index.js", "module.exports = 1\n"}, entry{"package/lib/evil.js", src})
		v := scan(t, Config{Previous: prevOf("1.0.0", base)}, artifact("somepkg", "1.0.1", cur))
		if _, ok := ids(v)[id]; !ok {
			t.Errorf("%s not flagged: %v", id, v.Findings)
			continue
		}
		for _, f := range v.Findings {
			if f.ID == id && !strings.HasPrefix(f.Location, "lib/evil.js:") {
				t.Errorf("%s location %q", id, f.Location)
			}
		}
	}
	cur := tgz(t, manifest(``), entry{"package/lib/e.js", "\n\nconst cp = require('child_process')\n"})
	v := scan(t, Config{Previous: prevOf("1.0.0", base)}, artifact("somepkg", "1.0.1", cur))
	if v.Findings[0].Location != "lib/e.js:3" {
		t.Fatalf("line: %v", v.Findings)
	}
	cur = tgz(t, manifest(``), entry{"package/dist/b.js", "var a = '" + blob + "';\n"})
	if v := scan(t, Config{}, artifact("somepkg", "1.0.1", cur)); len(v.Findings) != 0 {
		t.Fatalf("dist blob flagged: %v", v.Findings)
	}
}

func TestHighCapabilityWarns(t *testing.T) {
	cur := tgz(t, manifest(``), entry{"package/i.js", "read('~/.ssh/id_rsa')\n"})
	if v := scan(t, Config{}, artifact("somepkg", "1.0.0", cur)); v.Status != core.VerdictWarn {
		t.Fatalf("%s", v.Status)
	}
	cfg := Config{FailAt: core.SeverityHigh}
	if v := scan(t, cfg, artifact("somepkg", "1.0.0", cur)); v.Status != core.VerdictFail {
		t.Fatalf("%s", v.Status)
	}
	cfg = Config{Severities: map[string]core.Severity{RuleSensitiveFile: core.SeverityLow}}
	if v := scan(t, cfg, artifact("somepkg", "1.0.0", cur)); v.Status != core.VerdictPass {
		t.Fatalf("%s", v.Status)
	}
}

func TestBenignUpdateNotFlagged(t *testing.T) {
	src := "const cp = require('child_process');\nconst https = require('https');\neval('1')\n"
	old := tgz(t, manifest(`"postinstall":"node a.js"`), entry{"package/index.js", src})
	cur := tgz(t, manifest(`"postinstall":"node a.js"`), entry{"package/index.js", src + "// more\n"}, entry{"package/README.md", "hi"})
	pack := packSrc{`{"time":{"1.0.1":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"maintainers":[{"name":"a"}]},"1.0.1":{"maintainers":[{"name":"a"}]}}}`}
	v := scan(t, Config{Previous: prevOf("1.0.0", old), Packuments: pack}, artifact("somepkg", "1.0.1", cur))
	for id, s := range ids(v) {
		if s >= core.SeverityMedium {
			t.Errorf("flagged %s", id)
		}
	}
	if v.Status != core.VerdictPass {
		t.Fatalf("%s", v.Status)
	}
}

func TestPathTraversalRejected(t *testing.T) {
	cur := tgz(t, manifest(``), entry{"package/../../etc/evil.js", "require('child_process')"}, entry{"/abs/x.js", "eval(1)"})
	v := scan(t, Config{}, artifact("somepkg", "1.0.0", cur))
	if len(v.Findings) != 2 || v.Findings[0].ID != "npm-unsafe-path" || v.Findings[0].Severity != core.SeverityCritical {
		t.Fatalf("%v", v.Findings)
	}
	if v.Status != core.VerdictWarn {
		t.Fatalf("%s", v.Status)
	}
}

func TestLimits(t *testing.T) {
	big := entry{"package/big.js", strings.Repeat("a", 1<<20)}
	cur := tgz(t, manifest(``), big, big, big)
	v := scan(t, Config{Limits: Limits{MaxTotal: 2 << 20}}, artifact("somepkg", "1.0.0", cur))
	if v.Status != core.VerdictError || !strings.Contains(v.Summary, "limit") {
		t.Fatalf("total: %s %s", v.Status, v.Summary)
	}
	v = scan(t, Config{Limits: Limits{MaxCompressed: 100}}, artifact("somepkg", "1.0.0", cur))
	if v.Status != core.VerdictError {
		t.Fatalf("compressed: %s", v.Status)
	}
	var es []entry
	for range 50 {
		es = append(es, entry{"package/f.js", "x"})
	}
	v = scan(t, Config{Limits: Limits{MaxEntries: 10}}, artifact("somepkg", "1.0.0", tgz(t, es...)))
	if v.Status != core.VerdictError {
		t.Fatalf("entries: %s", v.Status)
	}
	v = scan(t, Config{}, artifact("somepkg", "1.0.0", []byte("not gzip")))
	if v.Status != core.VerdictError {
		t.Fatalf("garbage: %s", v.Status)
	}
}

func TestTyposquat(t *testing.T) {
	data := tgz(t, manifest(``))
	for _, name := range []string{"lodahs", "@typos/react", "reactt", "re-act", "l0dash"} {
		v := scan(t, Config{}, artifact(name, "1.0.0", data))
		if ids(v)["npm-typosquat"] != core.SeverityHigh || v.Status != core.VerdictWarn {
			t.Errorf("%s not flagged: %v", name, v.Findings)
		}
	}
	for _, name := range []string{"react", "lodash", "@types/node", "my-unrelated-package"} {
		if v := scan(t, Config{}, artifact(name, "1.0.0", data)); len(v.Findings) != 0 {
			t.Errorf("%s flagged: %v", name, v.Findings)
		}
	}
	if osaDistance("ab", "ba") != 1 || osaDistance("kitten", "sitting") != 3 {
		t.Fatal("distance")
	}
}

func TestPublishSignals(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	data := tgz(t, manifest(``))
	pack := packSrc{`{"time":{"9.0.0":"2026-12-08T10:00:00Z"},
		"versions":{"1.0.0":{"maintainers":[{"name":"alice"}]},"9.0.0":{"maintainers":[{"name":"mallory"}]}}}`}
	v := scan(t, Config{Previous: prevOf("1.0.0", data), Packuments: pack, Now: func() time.Time { return now }},
		artifact("somepkg", "9.0.0", data))
	got := ids(v)
	for _, id := range []string{"npm-maintainer-change", "npm-recent-publish", "npm-version-jump"} {
		if _, ok := got[id]; !ok {
			t.Errorf("%s missing: %v", id, v.Findings)
		}
	}
}

func TestVersionJump(t *testing.T) {
	data := tgz(t, manifest(``))
	v := scan(t, Config{Previous: prevOf("1.0.0", data)}, artifact("somepkg", "99.0.0", data))
	if _, ok := ids(v)["npm-version-jump"]; !ok {
		t.Fatalf("%v", v.Findings)
	}
}

type errPackuments struct{}

func (errPackuments) Packument(context.Context, string) ([]byte, error) {
	return nil, errors.New("registry down")
}

func TestScannerErrorsAreVerdictErrors(t *testing.T) {
	data := tgz(t, manifest(``))
	v := scan(t, Config{Packuments: errPackuments{}}, artifact("somepkg", "1.0.0", data))
	if v.Status != core.VerdictError {
		t.Fatalf("%s", v.Status)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := New(Config{}).Scan(ctx, artifact("somepkg", "1.0.0", data)); err == nil {
		t.Fatal("cancelled ctx should return an error")
	}
	s := New(Config{})
	if !s.Applies(core.FormatNPM) || s.Applies(core.FormatOCI) || s.Name() == "" {
		t.Fatal("applies")
	}
}
