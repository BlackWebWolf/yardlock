package helm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"go.yaml.in/yaml/v3"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// ErrProvenance is a .prov file that does not verify against the keyring or does not cover the chart archive.
var ErrProvenance = errors.New("helm provenance verification failed")

// ReadKeyring reads an ASCII-armored or binary (GnuPG legacy pubring) public keyring.
func ReadKeyring(b []byte) (openpgp.EntityList, error) {
	if bytes.Contains(b, []byte("-----BEGIN PGP")) {
		return openpgp.ReadArmoredKeyRing(bytes.NewReader(b))
	}
	return openpgp.ReadKeyRing(bytes.NewReader(b))
}

// VerifyProv checks the clearsigned provenance file against ring and that it lists chartFile (or its only file)
// with digest d. It returns the signer's identity.
func VerifyProv(ring openpgp.EntityList, prov []byte, chartFile string, d core.Digest) (string, error) {
	block, _ := clearsign.Decode(prov)
	if block == nil {
		return "", fmt.Errorf("%w: not a clearsigned provenance file", ErrProvenance)
	}
	signer, err := openpgp.CheckDetachedSignature(ring, bytes.NewReader(block.Bytes), block.ArmoredSignature.Body, nil)
	if err != nil {
		return "", fmt.Errorf("%w: signature: %v", ErrProvenance, err)
	}
	want, err := provDigest(block.Plaintext, chartFile)
	if err != nil {
		return "", err
	}
	if want != d {
		return "", fmt.Errorf("%w: provenance lists %s for %s, archive is %s", ErrProvenance, want, chartFile, d)
	}
	name := ""
	for id := range signer.Identities {
		name = id
		break
	}
	return name, nil
}

// provPlain is the signed text of a provenance file, or the file itself when it is not clearsigned.
func provPlain(prov []byte) []byte {
	if block, _ := clearsign.Decode(prov); block != nil {
		return block.Plaintext
	}
	return prov
}

// provDigest reads the "files:" section that follows the chart metadata ("...\n" separates them).
func provDigest(plain []byte, chartFile string) (core.Digest, error) {
	_, files, ok := strings.Cut(strings.ReplaceAll(string(plain), "\r\n", "\n"), "\n...\n")
	if !ok {
		return "", fmt.Errorf("%w: no files section", ErrProvenance)
	}
	var doc struct {
		Files map[string]string `yaml:"files"`
	}
	if err := yaml.Unmarshal([]byte(files), &doc); err != nil {
		return "", fmt.Errorf("%w: files section: %v", ErrProvenance, err)
	}
	sum, ok := doc.Files[chartFile]
	if !ok && len(doc.Files) == 1 {
		for _, s := range doc.Files {
			sum = s
		}
		ok = true
	}
	if !ok || !strings.HasPrefix(sum, "sha256:") {
		return "", fmt.Errorf("%w: no sha256 for %s", ErrProvenance, chartFile)
	}
	return core.Digest(strings.ToLower(sum)), nil
}

// Verifier checks chart provenance files against the configured keyring. Without a keyring it accepts every chart:
// a .prov file is still pinned and served, but nothing vouches for it.
type Verifier struct {
	ring    openpgp.EntityList
	keyring []byte
	rec     core.ProvenanceRecorder
}

// NewVerifier reads keyring (nil = no verification); rec stores the keyring with each verified version.
func NewVerifier(keyring []byte, rec core.ProvenanceRecorder) (*Verifier, error) {
	v := &Verifier{rec: rec}
	if len(bytes.TrimSpace(keyring)) == 0 {
		return v, nil
	}
	ring, err := ReadKeyring(keyring)
	if err != nil {
		return nil, fmt.Errorf("helm keyring: %w", err)
	}
	if len(ring) == 0 {
		return nil, errors.New("helm keyring: no keys")
	}
	v.ring, v.keyring = ring, keyring
	return v, nil
}

// Enabled reports whether a keyring is configured.
func (v *Verifier) Enabled() bool { return v != nil && len(v.ring) > 0 }

// Check verifies prov for the chart archive of version ver and records the keyring that verified it.
func (v *Verifier) Check(ctx context.Context, ver core.Version, chartFile string, d core.Digest, prov []byte) error {
	if !v.Enabled() {
		return nil
	}
	if _, err := VerifyProv(v.ring, prov, chartFile, d); err != nil {
		return fmt.Errorf("%w: %s: %w", core.ErrInvalid, ver.Ref.String()+"@"+ver.Name, err)
	}
	if v.rec == nil {
		return nil
	}
	return v.rec.RecordProvenance(ctx, ver.ID, core.ProvenanceInput{Kind: core.ProvHelmKeyring, Data: v.keyring})
}
