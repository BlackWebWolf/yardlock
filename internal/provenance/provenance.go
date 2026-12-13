// Package provenance persists the verification material captured at ingest (publisher
// checksums, signatures, keys, registry metadata) and serves it back to the integrity
// scanner, so re-verification needs no upstream access.
package provenance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/helm"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
	"github.com/BlackWebWolf/yardlock/internal/scan/integrity"
)

const maxBlob = 16 << 20

// Catalog is the subset of *catalog.Catalog the store needs.
type Catalog interface {
	PutProvenance(ctx context.Context, versionID core.ID, items []core.Provenance) error
	ListProvenance(ctx context.Context, versionID core.ID) ([]core.Provenance, error)
	SigningKeys(ctx context.Context, namespace string) ([]catalog.SigningKey, error)
}

// Store records material as content-addressed blobs plus catalog rows, and implements integrity.Source.
type Store struct {
	cat   Catalog
	blobs core.BlobStore
}

var (
	_ core.ProvenanceRecorder = (*Store)(nil)
	_ integrity.Source        = (*Store)(nil)
	_ integrity.GoSource      = (*Store)(nil)
	_ integrity.HelmSource    = (*Store)(nil)
)

func New(cat Catalog, blobs core.BlobStore) *Store { return &Store{cat: cat, blobs: blobs} }

func (s *Store) RecordProvenance(ctx context.Context, versionID core.ID, in ...core.ProvenanceInput) error {
	rows := make([]core.Provenance, 0, len(in))
	for _, m := range in {
		if !m.Kind.Valid() || len(m.Data) == 0 {
			return fmt.Errorf("%w: provenance %q needs a known kind and data", core.ErrInvalid, m.Kind)
		}
		info, err := s.blobs.Put(ctx, "", bytes.NewReader(m.Data))
		if err != nil {
			return fmt.Errorf("store %s: %w", m.Kind, err)
		}
		rows = append(rows, core.Provenance{VersionID: versionID, Kind: m.Kind, Name: m.Name,
			Digest: info.Digest, Size: info.Size, SourceURL: m.SourceURL})
	}
	return s.cat.PutProvenance(ctx, versionID, rows)
}

// material indexes the newest row per (kind, name) of a version.
type material struct {
	s    *Store
	rows map[key]core.Provenance
}

type key struct {
	kind core.ProvenanceKind
	name string
}

func (s *Store) load(ctx context.Context, versionID core.ID) (*material, error) {
	rows, err := s.cat.ListProvenance(ctx, versionID)
	if err != nil {
		return nil, err
	}
	m := &material{s: s, rows: map[key]core.Provenance{}}
	for _, r := range rows {
		m.rows[key{r.Kind, r.Name}] = r
	}
	return m, nil
}

// read returns the blob bytes, or nil when no such row exists. Bytes are returned as stored
// even if they no longer match the row digest: the scanner's signature and checksum checks fail on tampering.
func (m *material) read(ctx context.Context, kind core.ProvenanceKind, name string) ([]byte, error) {
	r, ok := m.rows[key{kind, name}]
	if !ok {
		return nil, nil
	}
	info, err := m.s.blobs.Stat(ctx, r.Digest)
	if err != nil {
		return nil, fmt.Errorf("%s blob %s: %w", kind, r.Digest, err)
	}
	rc, _, err := m.s.blobs.Get(ctx, info.Zone, r.Digest)
	if err != nil {
		return nil, fmt.Errorf("%s blob %s: %w", kind, r.Digest, err)
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, maxBlob+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBlob {
		return nil, fmt.Errorf("%w: %s blob exceeds %d bytes", core.ErrInvalid, kind, maxBlob)
	}
	return b, nil
}

func (m *material) has(kinds ...core.ProvenanceKind) bool {
	for k := range m.rows {
		for _, want := range kinds {
			if k.kind == want {
				return true
			}
		}
	}
	return false
}

func (s *Store) Terraform(ctx context.Context, v core.Version) (integrity.TerraformMaterial, error) {
	var out integrity.TerraformMaterial
	m, err := s.load(ctx, v.ID)
	if err != nil {
		return out, err
	}
	if !m.has(core.ProvTFShasums, core.ProvTFShasumsSig, core.ProvTFSigningKey) {
		return out, fmt.Errorf("%w: no terraform provenance for %s@%s", core.ErrNotFound, v.Ref, v.Name)
	}
	if out.SHA256SUMS, err = m.read(ctx, core.ProvTFShasums, ""); err != nil {
		return out, err
	}
	if out.Signature, err = m.read(ctx, core.ProvTFShasumsSig, ""); err != nil {
		return out, err
	}
	keys, err := m.read(ctx, core.ProvTFSigningKey, "")
	if err != nil {
		return out, err
	}
	if keys != nil {
		if err := json.Unmarshal(keys, &out.SigningKey); err != nil {
			out.SigningKey = []string{string(keys)}
		}
	}
	ns, _, _ := strings.Cut(v.Ref.Name, "/")
	pinned, err := s.cat.SigningKeys(ctx, ns)
	if err != nil {
		return out, err
	}
	for _, k := range pinned {
		out.PinnedFingerprints = append(out.PinnedFingerprints, k.Fingerprint)
	}
	return out, nil
}

func (s *Store) NPM(ctx context.Context, v core.Version) (integrity.NPMMaterial, error) {
	var out integrity.NPMMaterial
	m, err := s.load(ctx, v.ID)
	if err != nil {
		return out, err
	}
	if !m.has(core.ProvNPMVersion, core.ProvNPMRegistryKeys) {
		return out, fmt.Errorf("%w: no npm provenance for %s@%s", core.ErrNotFound, v.Ref, v.Name)
	}
	entry, err := m.read(ctx, core.ProvNPMVersion, "")
	if err != nil {
		return out, err
	}
	if entry != nil {
		var doc struct {
			Dist struct {
				Integrity  string          `json:"integrity"`
				Signatures []npm.Signature `json:"signatures"`
			} `json:"dist"`
		}
		if err := json.Unmarshal(entry, &doc); err != nil {
			return out, fmt.Errorf("%w: stored npm version entry: %v", core.ErrInvalid, err)
		}
		out.Integrity, out.Signatures = doc.Dist.Integrity, doc.Dist.Signatures
	}
	keys, err := m.read(ctx, core.ProvNPMRegistryKeys, "")
	if err != nil {
		return out, err
	}
	if keys != nil {
		if out.Keys, err = npm.ParseKeys(keys); err != nil {
			return out, fmt.Errorf("%w: stored npm registry keys: %v", core.ErrInvalid, err)
		}
	}
	out.PublishedAt = v.UpstreamPublishedAt
	return out, nil
}

func (s *Store) Raw(ctx context.Context, v core.Version, f core.VersionFile) (integrity.RawMaterial, error) {
	var out integrity.RawMaterial
	m, err := s.load(ctx, v.ID)
	if err != nil {
		return out, err
	}
	if _, ok := m.rows[key{core.ProvRawChecksum, f.Path}]; !ok {
		if _, ok := m.rows[key{core.ProvRawSignature, f.Path}]; !ok {
			return out, fmt.Errorf("%w: no raw provenance for %s", core.ErrNotFound, f.Path)
		}
	}
	if out.Checksums, err = m.read(ctx, core.ProvRawChecksum, f.Path); err != nil {
		return out, err
	}
	if out.Signature, err = m.read(ctx, core.ProvRawSignature, f.Path); err != nil {
		return out, err
	}
	pub, err := m.read(ctx, core.ProvRawPublisherKey, "")
	out.PublisherKey = string(pub)
	return out, err
}

func (s *Store) Go(ctx context.Context, v core.Version) (integrity.GoMaterial, error) {
	var out integrity.GoMaterial
	m, err := s.load(ctx, v.ID)
	if err != nil {
		return out, err
	}
	r, ok := m.rows[key{core.ProvGoSumDBLookup, ""}]
	if !ok {
		return out, fmt.Errorf("%w: no checksum database lookup for %s@%s", core.ErrNotFound, v.Ref, v.Name)
	}
	out.LookupDigest = r.Digest
	if out.Lookup, err = m.read(ctx, core.ProvGoSumDBLookup, ""); err != nil {
		return out, err
	}
	k, err := m.read(ctx, core.ProvGoSumDBKey, "")
	out.Key = string(k)
	return out, err
}

// TerraformModule returns the first module source record stored for v; later fetches never replace it.
func (s *Store) TerraformModule(ctx context.Context, v core.Version) ([]byte, error) {
	rows, err := s.cat.ListProvenance(ctx, v.ID)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if r.Kind == core.ProvTFModuleSource {
			m := &material{s: s, rows: map[key]core.Provenance{{r.Kind, r.Name}: r}}
			return m.read(ctx, r.Kind, r.Name)
		}
	}
	return nil, fmt.Errorf("%w: no terraform module source for %s@%s", core.ErrNotFound, v.Ref, v.Name)
}

func (s *Store) Helm(ctx context.Context, v core.Version) (integrity.HelmMaterial, error) {
	var out integrity.HelmMaterial
	m, err := s.load(ctx, v.ID)
	if err != nil {
		return out, err
	}
	entry, err := m.read(ctx, core.ProvHelmIndexEntry, "")
	if err != nil {
		return out, err
	}
	if entry != nil {
		var doc struct {
			Digest string `json:"digest"`
		}
		if err := json.Unmarshal(entry, &doc); err != nil {
			return out, fmt.Errorf("%w: stored helm index entry: %v", core.ErrInvalid, err)
		}
		out.IndexDigest = helm.Entry{"digest": doc.Digest}.Digest()
	}
	out.Keyring, err = m.read(ctx, core.ProvHelmKeyring, "")
	return out, err
}
