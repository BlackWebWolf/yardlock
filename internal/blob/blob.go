package blob

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// Key returns "<zone>/<algo>/<hex>" for a validated digest.
func Key(z core.Zone, d core.Digest) (string, error) {
	algo, hexs, err := Parse(d)
	if err != nil {
		return "", err
	}
	return string(z) + "/" + algo + "/" + hexs, nil
}

func Parse(d core.Digest) (algo, hexs string, err error) {
	algo, hexs, ok := strings.Cut(string(d), ":")
	if !ok || algo != "sha256" || len(hexs) != 64 {
		return "", "", fmt.Errorf("%w: digest %q", core.ErrInvalid, d)
	}
	if b, err := hex.DecodeString(hexs); err != nil || hex.EncodeToString(b) != hexs {
		return "", "", fmt.Errorf("%w: digest %q", core.ErrInvalid, d)
	}
	return algo, hexs, nil
}

// Spool copies r into a temp file while hashing, verifies against want (if
// non-empty) and returns the open file rewound to the start. Caller closes and removes it.
func Spool(dir string, want core.Digest, r io.Reader) (f *os.File, got core.Digest, size int64, err error) {
	if want != "" {
		if _, _, err := Parse(want); err != nil {
			return nil, "", 0, err
		}
	}
	f, err = os.CreateTemp(dir, "spool-*")
	if err != nil {
		return nil, "", 0, err
	}
	cleanup := func() { _ = f.Close(); _ = os.Remove(f.Name()) }
	h := sha256.New()
	size, err = io.Copy(io.MultiWriter(f, h), r)
	if err != nil {
		cleanup()
		return nil, "", 0, err
	}
	got = core.Digest("sha256:" + hex.EncodeToString(h.Sum(nil)))
	if want != "" && want != got {
		cleanup()
		return nil, "", 0, core.ErrDigestMismatch
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return nil, "", 0, err
	}
	return f, got, size, nil
}
