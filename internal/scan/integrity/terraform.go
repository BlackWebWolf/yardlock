package integrity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// TerraformMaterial is what the upstream client verified at fetch time.
type TerraformMaterial struct {
	SHA256SUMS []byte
	Signature  []byte   // detached, armored or binary
	SigningKey []string // ASCII-armored keys the registry supplied
	// PinnedFingerprints are the signer fingerprints recorded for the namespace (KeyStore).
	PinnedFingerprints []string
}

func (s *Scanner) terraform(ctx context.Context, a core.Artifact, sums map[string]hashes, rep *report) error {
	loc := a.Version.Ref.String()
	if s.cfg.Source == nil {
		rep.gap(loc, "no material source configured")
		return nil
	}
	m, err := s.cfg.Source.Terraform(ctx, a.Version)
	if err != nil {
		return rep.fromSource(loc, err)
	}
	switch {
	case len(m.SHA256SUMS) == 0 || len(m.Signature) == 0:
		rep.gap(loc, "SHA256SUMS or its signature not stored")
		return nil
	case len(m.SigningKey) == 0:
		rep.gap(loc, "signing key not stored")
		return nil
	case len(m.PinnedFingerprints) == 0:
		rep.gap(loc, "no pinned signing-key fingerprint recorded for the namespace")
		return nil
	}
	var ring openpgp.EntityList
	for _, k := range m.SigningKey {
		el, err := openpgp.ReadArmoredKeyRing(strings.NewReader(k))
		if err != nil {
			rep.fail(RuleSig, loc, "unreadable signing key: %v", err)
			return nil
		}
		ring = append(ring, el...)
	}
	signer, err := checkDetached(ring, bytes.NewReader(m.SHA256SUMS), m.Signature)
	if err != nil {
		rep.fail(RuleSig, loc, "SHA256SUMS signature: %v", err)
		return nil
	}
	fpr := fmt.Sprintf("%X", signer.PrimaryKey.Fingerprint)
	if !containsFold(m.PinnedFingerprints, fpr) {
		rep.fail(RuleKey, loc, "signed by %s, pinned %s", fpr, strings.Join(m.PinnedFingerprints, ","))
	}
	listed := map[string]string{}
	for line := range strings.SplitSeq(string(m.SHA256SUMS), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			listed[strings.TrimPrefix(f[1], "*")] = strings.ToLower(f[0])
		}
	}
	for _, f := range a.Files {
		h, ok := sums[f.Path]
		if !ok {
			continue
		}
		want, ok := listed[f.Path]
		switch {
		case !ok:
			rep.fail(RuleChecksum, f.Path, "not listed in SHA256SUMS")
		case want != h.sha256:
			rep.fail(RuleChecksum, f.Path, "SHA256SUMS has %s, bytes hash to %s", want, h.sha256)
		}
	}
	return nil
}

func checkDetached(ring openpgp.EntityList, signed io.Reader, sig []byte) (*openpgp.Entity, error) {
	if len(ring) == 0 {
		return nil, errors.New("no signing keys")
	}
	if bytes.HasPrefix(bytes.TrimSpace(sig), []byte("-----BEGIN")) {
		return openpgp.CheckArmoredDetachedSignature(ring, signed, bytes.NewReader(sig), nil)
	}
	return openpgp.CheckDetachedSignature(ring, signed, bytes.NewReader(sig), nil)
}

func containsFold(ss []string, s string) bool {
	for _, x := range ss {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}
