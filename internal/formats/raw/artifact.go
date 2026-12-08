package raw

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"path"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var ErrSignature = errors.New("signature verification failed")

type Platform struct{ OS, Arch string }

// Artifact describes one tool published at URLs derived from {version}, {os} and {arch}.
// Cosign keyless verification is not supported yet; Checksum and/or Signature must be set.
type Artifact struct {
	Package   string // logical name, e.g. "hashicorp/terragrunt"
	URL       string // template
	Platforms []Platform
	// Checksum is a template for a file holding "<hash>  <file>" lines or a bare hash (sha256 or sha512).
	Checksum string
	// Signature is a template for a detached GPG signature of Checksum when set, else of the artifact itself.
	Signature string
	// PublisherKey is the pinned ASCII-armored public key (or key ring).
	PublisherKey string

	keyring openpgp.EntityList
}

func (a *Artifact) prepare() error {
	if a.Package == "" || a.URL == "" || len(a.Platforms) == 0 {
		return fmt.Errorf("%w: artifact needs package, url and platforms", core.ErrInvalid)
	}
	if a.Checksum == "" && a.Signature == "" {
		return fmt.Errorf("%w: artifact %s has no publisher verification", core.ErrInvalid, a.Package)
	}
	if a.Signature != "" {
		kr, err := openpgp.ReadArmoredKeyRing(strings.NewReader(a.PublisherKey))
		if err != nil || len(kr) == 0 {
			return fmt.Errorf("%w: artifact %s publisher key: %v", core.ErrInvalid, a.Package, err)
		}
		a.keyring = kr
	}
	return nil
}

func expand(tmpl, version string, p Platform) string {
	return strings.NewReplacer("{version}", version, "{os}", p.OS, "{arch}", p.Arch).Replace(tmpl)
}

func fileName(u string) (string, error) {
	pu, err := url.Parse(u)
	if err != nil {
		return "", fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	n := path.Base(pu.Path)
	if n == "" || n == "." || n == "/" {
		return "", fmt.Errorf("%w: no file name in %s", core.ErrInvalid, u)
	}
	return n, nil
}

// ChecksumFor extracts the hash listed for file; a lone bare hash applies to any file.
func ChecksumFor(sums []byte, file string) (string, error) {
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
	return "", fmt.Errorf("%w: no checksum for %s", core.ErrDigestMismatch, file)
}

func isHash(s string) bool {
	if len(s) != 64 && len(s) != 128 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func hasher(hexLen int) hash.Hash {
	if hexLen == 128 {
		return sha512.New()
	}
	return sha256.New()
}

func (a *Artifact) verifySig(signed, sig []byte) error {
	var err error
	if bytes.HasPrefix(bytes.TrimSpace(sig), []byte("-----BEGIN")) {
		_, err = openpgp.CheckArmoredDetachedSignature(a.keyring, bytes.NewReader(signed), bytes.NewReader(sig), nil)
	} else {
		_, err = openpgp.CheckDetachedSignature(a.keyring, bytes.NewReader(signed), bytes.NewReader(sig), nil)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return nil
}
