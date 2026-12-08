package integrity

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// RawMaterial is the publisher verification data of one raw file. At least one of
// Checksums and Signature is required. Signature signs Checksums when set, else the file.
type RawMaterial struct {
	Checksums    []byte
	Signature    []byte
	PublisherKey string // pinned ASCII-armored key or ring
}

func (s *Scanner) raw(ctx context.Context, a core.Artifact, sums map[string]hashes, rep *report) error {
	for _, f := range a.Files {
		if s.cfg.Source == nil {
			rep.gap(f.Path, "no material source configured")
			continue
		}
		m, err := s.cfg.Source.Raw(ctx, a.Version, f)
		if err != nil {
			if err := rep.fromSource(f.Path, err); err != nil {
				return err
			}
			continue
		}
		if len(m.Checksums) == 0 && len(m.Signature) == 0 {
			rep.gap(f.Path, "no publisher checksum or signature stored")
			continue
		}
		if len(m.Checksums) > 0 {
			s.rawChecksum(f, m, sums, rep)
		}
		if len(m.Signature) > 0 {
			s.rawSignature(ctx, a, f, m, rep)
		}
	}
	return nil
}

func (*Scanner) rawChecksum(f core.VersionFile, m RawMaterial, sums map[string]hashes, rep *report) {
	want, err := checksumFor(m.Checksums, f.Path)
	if err != nil {
		rep.fail(RuleChecksum, f.Path, "%v", err)
		return
	}
	h, ok := sums[f.Path]
	if !ok {
		return
	}
	algo := "sha256"
	if len(want) == 128 {
		algo = "sha512"
	}
	if got := h.of(algo); got != want {
		rep.fail(RuleChecksum, f.Path, "publisher checksum %s, bytes hash to %s", want, got)
	}
}

func (*Scanner) rawSignature(ctx context.Context, a core.Artifact, f core.VersionFile, m RawMaterial, rep *report) {
	ring, err := openpgp.ReadArmoredKeyRing(strings.NewReader(m.PublisherKey))
	if err != nil || len(ring) == 0 {
		rep.gap(f.Path, "publisher key not stored or unreadable")
		return
	}
	var signed io.Reader = bytes.NewReader(m.Checksums)
	if len(m.Checksums) == 0 {
		rc, err := a.Open(ctx, f)
		if err != nil {
			rep.gap(f.Path, "open: %v", err)
			return
		}
		defer func() { _ = rc.Close() }()
		signed = rc
	}
	if _, err := checkDetached(ring, signed, m.Signature); err != nil {
		rep.fail(RuleSig, f.Path, "publisher signature: %v", err)
	}
}

func checksumFor(sums []byte, file string) (string, error) {
	var bare string
	lines := 0
	for line := range strings.SplitSeq(string(sums), "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 0:
		case len(f) == 1 && isHash(f[0]):
			bare = strings.ToLower(f[0])
			lines++
		case len(f) == 2 && isHash(f[0]):
			lines++
			if path.Base(strings.TrimPrefix(f[1], "*")) == file {
				return strings.ToLower(f[0]), nil
			}
		}
	}
	if bare != "" && lines == 1 {
		return bare, nil
	}
	return "", fmt.Errorf("no publisher checksum for %s", file)
}

func isHash(s string) bool {
	if len(s) != 64 && len(s) != 128 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
