// Package integrity re-verifies a quarantined artifact from stored data only: pinned
// digests, stored checksum/signature material and pinned keys. It needs no network.
package integrity

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

const Name = "integrity"

// Check re-verifies digests, checksums and signatures from stored material; Deps.Provenance is its Source.
var Check = check.Descriptor{
	Name:    Name,
	Kinds:   []check.Kind{check.KindIntegrity},
	Formats: []core.Format{core.FormatTerraform, core.FormatNPM, core.FormatOCI, core.FormatRaw, core.FormatGo, core.FormatTerraformModule, core.FormatHelm},
	Doc:     "pinned digests, stored checksums and signatures, pinned keys; no network",
	New: func(d check.Deps) (core.Scanner, error) {
		src, _ := d.Provenance.(Source)
		return New(Config{Source: src}), nil
	},
}

const (
	RuleDigest   = "integrity-digest-mismatch"
	RuleBlob     = "integrity-blob-missing"
	RuleChecksum = "integrity-checksum-mismatch"
	RuleSig      = "integrity-signature-invalid"
	RuleKey      = "integrity-key-changed"
	RuleMaterial = "integrity-material-missing"
	RuleOCI      = "integrity-oci-structure"
)

// Source returns verification material stored with a version. It must be readable
// without upstream access; core.ErrNotFound means the material is not stored.
type Source interface {
	Terraform(ctx context.Context, v core.Version) (TerraformMaterial, error)
	NPM(ctx context.Context, v core.Version) (NPMMaterial, error)
	Raw(ctx context.Context, v core.Version, f core.VersionFile) (RawMaterial, error)
}

type Config struct {
	Source Source // nil = no material is stored: terraform, npm and raw report error
	// AllowMissingChildren tolerates index children absent from the version (platform allow-list at fetch).
	AllowMissingChildren bool
	Now                  func() time.Time
}

type Scanner struct{ cfg Config }

func New(cfg Config) *Scanner {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Scanner{cfg: cfg}
}

func (*Scanner) Name() string { return Name }

func (*Scanner) Applies(core.Format) bool { return true }

type report struct {
	fails, gaps []core.Finding
}

func (r *report) fail(rule, loc, format string, args ...any) {
	r.fails = append(r.fails, core.Finding{ID: rule, Severity: core.SeverityCritical, Title: rule, Description: fmt.Sprintf(format, args...), Location: loc})
}

func (r *report) gap(loc, format string, args ...any) {
	r.gaps = append(r.gaps, core.Finding{ID: RuleMaterial, Severity: core.SeverityHigh, Title: "verification material unavailable", Description: fmt.Sprintf(format, args...), Location: loc})
}

// fromSource classifies a Source error: not stored is a gap, anything else aborts the scan.
func (r *report) fromSource(loc string, err error) error {
	if errors.Is(err, core.ErrNotFound) {
		r.gap(loc, "%v", err)
		return nil
	}
	return err
}

type hashes struct{ sha256, sha512 string }

func (h hashes) of(algo string) string {
	switch algo {
	case "sha256":
		return h.sha256
	case "sha512":
		return h.sha512
	}
	return ""
}

func (s *Scanner) Scan(ctx context.Context, a core.Artifact) (core.ScanVerdict, error) {
	start := s.cfg.Now()
	rep := &report{}
	err := s.run(ctx, a, rep)
	if ctx.Err() != nil {
		return core.ScanVerdict{}, ctx.Err()
	}
	v := core.ScanVerdict{Scanner: Name, VersionID: a.Version.ID, Digest: a.Version.Digest, StartedAt: start, FinishedAt: s.cfg.Now()}
	v.Findings = append(rep.fails, rep.gaps...)
	switch {
	case len(rep.fails) > 0:
		v.Status = core.VerdictFail
		v.Summary = fmt.Sprintf("%d integrity failures", len(rep.fails))
	case err != nil:
		v.Status = core.VerdictError
		v.Summary = err.Error()
	case len(rep.gaps) > 0:
		v.Status = core.VerdictError
		v.Summary = fmt.Sprintf("verification material missing (%d gaps)", len(rep.gaps))
	default:
		v.Status = core.VerdictPass
		v.Summary = fmt.Sprintf("%d files verified", len(a.Files))
	}
	return v, nil
}

func (s *Scanner) run(ctx context.Context, a core.Artifact, rep *report) error {
	if len(a.Files) == 0 {
		return fmt.Errorf("%w: artifact has no files", core.ErrInvalid)
	}
	sums := s.checkFiles(ctx, a, rep)
	if a.Version.Digest == "" {
		rep.gap(a.Version.Ref.String(), "version has no pinned digest")
	} else if !hasDigest(a.Files, a.Version.Digest) {
		rep.fail(RuleDigest, a.Version.Ref.String(), "pinned version digest %s matches no file", a.Version.Digest)
	}
	switch a.Version.Ref.Format {
	case core.FormatTerraform:
		return s.terraform(ctx, a, sums, rep)
	case core.FormatNPM:
		return s.npm(ctx, a, sums, rep)
	case core.FormatOCI:
		return s.oci(ctx, a, rep)
	case core.FormatRaw:
		return s.raw(ctx, a, sums, rep)
	case core.FormatGo:
		return s.golang(ctx, a, sums, rep)
	case core.FormatTerraformModule:
		return s.terraformModule(ctx, a, rep)
	case core.FormatHelm:
		return s.helm(ctx, a, rep)
	}
	return fmt.Errorf("%w: format %q", core.ErrInvalid, a.Version.Ref.Format)
}

func hasDigest(files []core.VersionFile, d core.Digest) bool {
	for _, f := range files {
		if f.Digest == d {
			return true
		}
	}
	return false
}

// checkFiles hashes every file once and compares it to its pinned digest.
func (s *Scanner) checkFiles(ctx context.Context, a core.Artifact, rep *report) map[string]hashes {
	out := map[string]hashes{}
	for _, f := range a.Files {
		algo, want, ok := strings.Cut(string(f.Digest), ":")
		if !ok || (algo != "sha256" && algo != "sha512") {
			rep.gap(f.Path, "file has no usable pinned digest %q", f.Digest)
			continue
		}
		rc, err := a.Open(ctx, f)
		if errors.Is(err, core.ErrNotFound) {
			rep.fail(RuleBlob, f.Path, "blob %s is not present", f.Digest)
			continue
		}
		if err != nil {
			rep.gap(f.Path, "open: %v", err)
			continue
		}
		h, n, err := hashReader(rc)
		_ = rc.Close()
		if err != nil {
			rep.gap(f.Path, "read: %v", err)
			continue
		}
		out[f.Path] = h
		if got := h.of(algo); got != want {
			rep.fail(RuleDigest, f.Path, "bytes hash to %s:%s, pinned %s", algo, got, f.Digest)
		}
		if f.Size > 0 && n != f.Size {
			rep.fail(RuleDigest, f.Path, "size %d, pinned %d", n, f.Size)
		}
	}
	return out
}

func hashReader(r io.Reader) (hashes, int64, error) {
	h1, h5 := sha256.New(), sha512.New()
	n, err := io.Copy(io.MultiWriter(h1, h5), r)
	return hashes{hex.EncodeToString(h1.Sum(nil)), hex.EncodeToString(h5.Sum(nil))}, n, err
}

func readAll(ctx context.Context, a core.Artifact, f core.VersionFile, limit int64) ([]byte, error) {
	rc, err := a.Open(ctx, f)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", core.ErrInvalid, f.Path, limit)
	}
	return b, nil
}
