package integrity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/gomod"
)

// GoMaterial is the checksum database lookup response stored at ingest and the database's verifier key.
type GoMaterial struct {
	Lookup []byte
	// LookupDigest is the digest the lookup was stored under; the bytes must still hash to it.
	LookupDigest core.Digest
	Key          string
}

// GoSource is the Go part of Source; it is separate so other Source implementations need not change.
type GoSource interface {
	Go(ctx context.Context, v core.Version) (GoMaterial, error)
}

func (s *Scanner) golang(ctx context.Context, a core.Artifact, sums map[string]hashes, rep *report) error {
	loc := a.Version.Ref.String()
	src, ok := s.cfg.Source.(GoSource)
	if !ok {
		rep.gap(loc, "no Go material source configured")
		return nil
	}
	m, err := src.Go(ctx, a.Version)
	if err != nil {
		return rep.fromSource(loc, err)
	}
	if len(m.Lookup) == 0 || m.Key == "" {
		rep.gap(loc, "checksum database lookup or key not stored")
		return nil
	}
	if algo, want, _ := strings.Cut(string(m.LookupDigest), ":"); algo == "sha256" {
		if h := sha256.Sum256(m.Lookup); hex.EncodeToString(h[:]) != want {
			rep.fail(RuleChecksum, loc, "stored checksum database lookup does not hash to %s", m.LookupDigest)
			return nil
		}
	}
	lines, err := gomod.VerifyLookup(m.Lookup, m.Key)
	if err != nil {
		rep.fail(RuleSig, loc, "checksum database lookup: %v", err)
		return nil
	}
	zipWant, modWant := gomod.SumLines(lines, a.Version.Ref.Name, a.Version.Name)
	for _, f := range a.Files {
		var want, got string
		var err error
		switch {
		case strings.HasSuffix(f.Path, ".zip"):
			want = zipWant
			if _, ok := sums[f.Path]; !ok {
				continue
			}
			rc, oerr := a.Open(ctx, f)
			if oerr != nil {
				rep.gap(f.Path, "open: %v", oerr)
				continue
			}
			got, err = gomod.HashZip(rc, "")
			_ = rc.Close()
		case strings.HasSuffix(f.Path, ".mod"):
			want = modWant
			if _, ok := sums[f.Path]; !ok {
				continue
			}
			b, rerr := readAll(ctx, a, f, 16<<20)
			if rerr != nil {
				rep.gap(f.Path, "read: %v", rerr)
				continue
			}
			got, err = gomod.HashMod(b)
		default:
			continue
		}
		switch {
		case want == "":
			rep.fail(RuleChecksum, f.Path, "checksum database lists no hash for %s", f.Path)
		case err != nil:
			rep.fail(RuleChecksum, f.Path, "hash: %v", err)
		case got != want:
			rep.fail(RuleChecksum, f.Path, "checksum database %s, bytes hash to %s", want, got)
		}
	}
	return nil
}
