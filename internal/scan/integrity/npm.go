package integrity

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
)

// NPMMaterial is the registry dist metadata of one version plus the pinned registry keys.
type NPMMaterial struct {
	Integrity   string // SRI, dist.integrity
	Signatures  []npm.Signature
	Keys        []npm.RegistryKey
	PublishedAt *time.Time // key expiry is judged at this time, else now
}

func (s *Scanner) npm(ctx context.Context, a core.Artifact, sums map[string]hashes, rep *report) error {
	loc := a.Version.Ref.String()
	if s.cfg.Source == nil {
		rep.gap(loc, "no material source configured")
		return nil
	}
	m, err := s.cfg.Source.NPM(ctx, a.Version)
	if err != nil {
		return rep.fromSource(loc, err)
	}
	if m.Integrity == "" || len(m.Signatures) == 0 || len(m.Keys) == 0 {
		rep.gap(loc, "SRI integrity, registry signatures or registry keys not stored")
		return nil
	}
	var tgz *core.VersionFile
	for i, f := range a.Files {
		if strings.HasSuffix(f.Path, ".tgz") || strings.HasSuffix(f.Path, ".tar.gz") {
			tgz = &a.Files[i]
			break
		}
	}
	if tgz == nil {
		return fmt.Errorf("%w: no npm tarball in artifact", core.ErrInvalid)
	}
	want, err := npm.SHA512FromSRI(m.Integrity)
	if err != nil {
		rep.fail(RuleChecksum, tgz.Path, "%v", err)
	} else if h, ok := sums[tgz.Path]; ok && h.sha512 != hex.EncodeToString(want) {
		rep.fail(RuleChecksum, tgz.Path, "bytes sha512 %s differ from SRI integrity", h.sha512)
	}
	at := s.cfg.Now()
	if m.PublishedAt != nil {
		at = *m.PublishedAt
	}
	switch err := npm.VerifySignatures(m.Keys, a.Version.Ref.Name, a.Version.Name, m.Integrity, m.Signatures, at); {
	case errors.Is(err, npm.ErrUnknownKey):
		rep.gap(loc, "%v", err)
	case err != nil:
		rep.fail(RuleSig, loc, "%v", err)
	}
	return nil
}
