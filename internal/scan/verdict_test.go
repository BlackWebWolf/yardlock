package scan

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func TestSignedVerdictSurvivesMicrosecondStorage(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.FixedZone("x", 3600))
	v := core.ScanVerdict{Scanner: "osv", Status: core.VerdictWarn, StartedAt: t0, FinishedAt: t0.Add(time.Second),
		Findings: []core.Finding{{ID: "GHSA-1", Severity: core.SeverityHigh}, {ID: "CVE-2", Severity: core.SeverityLow}}}
	d := core.Digest("sha256:" + strings.Repeat("a", 64))
	sv, err := SignVerdict(priv, 9, d, v, t0)
	if err != nil {
		t.Fatal(err)
	}
	if sv.VersionID != 9 || sv.Digest != d || sv.KeyID != KeyID(pub) {
		t.Fatalf("not bound: %+v", sv)
	}
	stored := sv
	stored.StartedAt = sv.StartedAt.Truncate(time.Microsecond).In(time.Local)
	stored.SignedAt = sv.SignedAt.Truncate(time.Microsecond)
	if err := VerifyVerdict(pub, stored); err != nil {
		t.Fatal(err)
	}
	b, err := SigningBytes(sv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), `{"digest":"sha256:`) || !strings.Contains(string(b), `"type":"yardlock.scan_verdict.v1"`) {
		t.Fatalf("not JCS: %s", b)
	}
	swapped := sv
	swapped.Findings = []core.Finding{sv.Findings[1], sv.Findings[0]}
	if VerifyVerdict(pub, swapped) == nil {
		t.Fatal("reordered findings verified")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if VerifyVerdict(other, sv) == nil {
		t.Fatal("wrong key verified")
	}
	unsigned := sv
	unsigned.Signature = nil
	if VerifyVerdict(pub, unsigned) == nil {
		t.Fatal("unsigned verified")
	}
}
