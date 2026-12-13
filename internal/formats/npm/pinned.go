package npm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sync"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const (
	maxPinnedEntry = 16 << 20
	maxSeenChanges = 4096
	maxPinnedCache = 512
)

// ProvenanceLister lists the verification material stored at ingest, oldest first (*catalog.Catalog does).
type ProvenanceLister interface {
	ListProvenance(ctx context.Context, versionID core.ID) ([]core.Provenance, error)
}

// pinnedStore serves the packument version entries captured at ingest (core.ProvNPMVersion).
type pinnedStore struct {
	lister ProvenanceLister
	blobs  core.BlobStore

	mu    sync.Mutex
	cache map[core.Digest][]byte
	seen  map[string]struct{}
}

func newPinnedStore(l ProvenanceLister, b core.BlobStore) *pinnedStore {
	return &pinnedStore{lister: l, blobs: b, cache: map[core.Digest][]byte{}, seen: map[string]struct{}{}}
}

// entry returns the version entry stored when the version was first pinned, or nil when it was ingested
// without one. The oldest row wins: a later row must never change what an approved version resolves to.
func (p *pinnedStore) entry(ctx context.Context, versionID core.ID) ([]byte, error) {
	rows, err := p.lister.ListProvenance(ctx, versionID)
	if err != nil {
		return nil, err
	}
	var row *core.Provenance
	for i := range rows {
		if rows[i].Kind == core.ProvNPMVersion {
			row = &rows[i]
			break
		}
	}
	if row == nil {
		return nil, nil
	}
	p.mu.Lock()
	b, ok := p.cache[row.Digest]
	p.mu.Unlock()
	if ok {
		return b, nil
	}
	info, err := p.blobs.Stat(ctx, row.Digest)
	if err != nil {
		return nil, fmt.Errorf("pinned npm entry %s: %w", row.Digest, err)
	}
	rc, _, err := p.blobs.Get(ctx, info.Zone, row.Digest)
	if err != nil {
		return nil, fmt.Errorf("pinned npm entry %s: %w", row.Digest, err)
	}
	defer func() { _ = rc.Close() }()
	b, err = io.ReadAll(io.LimitReader(rc, maxPinnedEntry+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPinnedEntry {
		return nil, fmt.Errorf("%w: pinned npm entry exceeds %d bytes", core.ErrInvalid, maxPinnedEntry)
	}
	p.mu.Lock()
	if len(p.cache) >= maxPinnedCache {
		clear(p.cache)
	}
	p.cache[row.Digest] = b
	p.mu.Unlock()
	return b, nil
}

// firstSeen reports true once per key, bounded.
func (p *pinnedStore) firstSeen(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.seen[key]; ok {
		return false
	}
	if len(p.seen) >= maxSeenChanges {
		clear(p.seen)
	}
	p.seen[key] = struct{}{}
	return true
}

// pin replaces the live entry of every approved version in the packument with the entry stored at
// ingest, so dist, dependencies, bin and the rest cannot change after approval. Versions without a
// stored entry keep the live one. Top-level fields, dist-tags and time stay live; versions that upstream
// no longer lists are still served from the stored entry.
func (a *Adapter) pin(ctx context.Context, name string, live []byte, approved []core.Version) ([]byte, error) {
	if a.pinned == nil {
		return live, nil
	}
	var doc obj
	if err := json.Unmarshal(live, &doc); err != nil {
		return nil, fmt.Errorf("%w: packument: %v", core.ErrUpstream, err)
	}
	var versions obj
	if err := json.Unmarshal(doc["versions"], &versions); err != nil {
		return nil, fmt.Errorf("%w: packument versions: %v", core.ErrUpstream, err)
	}
	if versions == nil {
		versions = obj{}
	}
	for _, v := range approved {
		stored, err := a.pinned.entry(ctx, v.ID)
		if err != nil {
			return nil, err
		}
		if stored == nil {
			a.log.Warn("npm: no pinned entry, serving live metadata", "package", name, "version", v.Name)
			continue
		}
		if cur, ok := versions[v.Name]; ok {
			a.reportChange(ctx, name, v.Name, stored, cur)
		}
		versions[v.Name] = stored
	}
	if err := put(doc, "versions", versions); err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

// changedFields names the security-relevant fields on which the live entry differs from the stored one.
func changedFields(stored, live []byte) []string {
	var s, l obj
	if json.Unmarshal(stored, &s) != nil || json.Unmarshal(live, &l) != nil {
		return nil
	}
	var out []string
	var sd, ld obj
	_ = json.Unmarshal(s["dist"], &sd)
	_ = json.Unmarshal(l["dist"], &ld)
	for _, f := range []string{"integrity", "shasum", "signatures"} {
		if !sameJSON(sd[f], ld[f]) {
			out = append(out, "dist."+f)
		}
	}
	for _, f := range []string{"dependencies", "optionalDependencies", "peerDependencies", "bin", "scripts"} {
		if !sameJSON(s[f], l[f]) {
			out = append(out, f)
		}
	}
	return out
}

func sameJSON(a, b json.RawMessage) bool {
	var x, y any
	if len(a) == 0 || len(b) == 0 {
		return len(a) == len(b)
	}
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return bytes.Equal(a, b)
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return bytes.Equal(xa, ya)
}

// reportChange logs and audits (once per distinct live entry) that upstream changed a pinned version.
func (a *Adapter) reportChange(ctx context.Context, name, version string, stored, live []byte) {
	fields := changedFields(stored, live)
	if len(fields) == 0 {
		return
	}
	sum := sha256.Sum256(live)
	if !a.pinned.firstSeen(name + "@" + version + "|" + hex.EncodeToString(sum[:8])) {
		return
	}
	a.log.Warn("npm: upstream metadata of a pinned version changed; keeping pinned entry",
		"package", name, "version", version, "fields", fields)
	if a.deps.Audit == nil {
		return
	}
	_, err := a.deps.Audit.Append(ctx, core.AuditEvent{
		At: a.deps.Now(), Actor: "system:gateway", Action: "version.metadata_changed",
		Subject: "version:npm:" + name + "@" + version,
		Data:    map[string]any{"fields": fields, "live_sha256": hex.EncodeToString(sum[:])},
	})
	if err != nil {
		a.log.Error("npm: audit metadata change", "package", name, "version", version, "err", err)
	}
}

// storedPackument builds a packument of the approved versions from the entries stored at ingest, for when
// upstream is unavailable. Dist-tags come from the catalog's aliases; Filter drops any not approved.
func (a *Adapter) storedPackument(ctx context.Context, name string, pkgID core.ID, approved []core.Version, upErr error) ([]byte, error) {
	if a.pinned == nil {
		return nil, upErr
	}
	versions, names := obj{}, map[core.ID]string{}
	for _, v := range approved {
		stored, err := a.pinned.entry(ctx, v.ID)
		if err != nil {
			return nil, err
		}
		if stored != nil {
			versions[v.Name] = stored
			names[v.ID] = v.Name
		}
	}
	if len(versions) == 0 {
		return nil, upErr
	}
	aliases, err := a.deps.Catalog.ListAliases(ctx, pkgID)
	if err != nil {
		return nil, err
	}
	tags := map[string]string{}
	for _, al := range aliases {
		if n, ok := names[al.VersionID]; ok {
			tags[al.Alias] = n
		}
	}
	return json.Marshal(map[string]any{"name": name, "versions": versions, "dist-tags": tags})
}
