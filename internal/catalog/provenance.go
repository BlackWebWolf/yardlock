package catalog

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// PutProvenance records rows for blobs already in the blob store; idempotent per
// (version, kind, name, digest). One version.provenance audit event covers the added rows.
func (c *Catalog) PutProvenance(ctx context.Context, versionID core.ID, items []core.Provenance) error {
	return c.inTx(ctx, func(tx pgx.Tx) error {
		var added []any
		now := c.now().UTC()
		for _, p := range items {
			if !p.Kind.Valid() || p.Digest == "" || p.Size < 0 {
				return invalid("provenance kind, digest or size")
			}
			tag, err := tx.Exec(ctx, `
				INSERT INTO version_provenance (version_id, kind, name, digest, size, source_url, fetched_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING`,
				versionID, string(p.Kind), p.Name, string(p.Digest), p.Size, p.SourceURL, orNow(p.FetchedAt, now))
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				added = append(added, map[string]any{"kind": string(p.Kind), "name": p.Name, "digest": string(p.Digest), "url": p.SourceURL})
			}
		}
		if len(added) == 0 {
			return nil
		}
		v, err := loadVersion(ctx, tx, versionID, false)
		if err != nil {
			return err
		}
		return c.emit(ctx, tx, now, "system:gateway", "version.provenance", versionSubject(v), map[string]any{"material": added})
	})
}

// ListProvenance returns the rows of a version, oldest first.
func (c *Catalog) ListProvenance(ctx context.Context, versionID core.ID) ([]core.Provenance, error) {
	rows, err := c.pool.Query(ctx, `SELECT version_id, kind, name, digest, size, source_url, fetched_at
		FROM version_provenance WHERE version_id = $1 ORDER BY fetched_at, kind, name, digest`, versionID)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.Provenance, error) {
		var p core.Provenance
		var kind, d string
		err := r.Scan(&p.VersionID, &kind, &p.Name, &d, &p.Size, &p.SourceURL, &p.FetchedAt)
		p.Kind, p.Digest = core.ProvenanceKind(kind), core.Digest(d)
		return p, err
	})
	return out, mapErr(err)
}

// SigningKey is one pinned signer fingerprint of a Terraform provider namespace.
type SigningKey struct {
	Namespace   string
	Fingerprint string
	FirstSeen   time.Time
	LastSeen    time.Time
	KeyDigest   string // digest of the armored key material, when known
	AcceptedBy  string // empty = recorded on first sight
	Reason      string
}

var fingerprintRe = regexp.MustCompile(`^[0-9A-F]{16,64}$`)

// ObserveSigningKey implements upstream.KeyStore: the first fingerprint of a namespace is pinned.
func (c *Catalog) ObserveSigningKey(ctx context.Context, namespace, fingerprint string) (known []string, first bool, err error) {
	fingerprint = strings.ToUpper(fingerprint)
	if namespace == "" || !fingerprintRe.MatchString(fingerprint) {
		return nil, false, invalid("signing key namespace or fingerprint")
	}
	var keys []SigningKey
	err = c.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "signing_key:"+namespace); err != nil {
			return err
		}
		var err error
		if keys, err = listSigningKeys(ctx, tx, namespace); err != nil {
			return err
		}
		now := c.now().UTC()
		switch {
		case len(keys) == 0:
			first = true
			if _, err := tx.Exec(ctx, `INSERT INTO terraform_signing_keys (namespace, fingerprint, first_seen, last_seen)
				VALUES ($1, $2, $3, $3)`, namespace, fingerprint, now); err != nil {
				return err
			}
			return c.emit(ctx, tx, now, "system:gateway", "signing_key.first_seen", "terraform-namespace:"+namespace,
				map[string]any{"fingerprint": fingerprint})
		case slices.ContainsFunc(keys, func(k SigningKey) bool { return k.Fingerprint == fingerprint }):
			_, err := tx.Exec(ctx, `UPDATE terraform_signing_keys SET last_seen = GREATEST(last_seen, $3)
				WHERE namespace = $1 AND fingerprint = $2`, namespace, fingerprint, now)
			return err
		}
		return nil
	})
	if err != nil || first {
		return nil, first, err
	}
	for _, k := range keys {
		known = append(known, k.Fingerprint)
	}
	return known, false, nil
}

// AcceptSigningKey pins fingerprint for namespace in addition to the recorded ones: the
// operator's explicit approval of a key rotation.
func (c *Catalog) AcceptSigningKey(ctx context.Context, namespace, fingerprint, actor, reason string) error {
	fingerprint = strings.ToUpper(strings.ReplaceAll(fingerprint, " ", ""))
	if namespace == "" || !fingerprintRe.MatchString(fingerprint) {
		return invalid("signing key namespace or fingerprint")
	}
	if actor == "" || strings.TrimSpace(reason) == "" {
		return invalid("actor and reason are required to accept a signing key")
	}
	return c.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "signing_key:"+namespace); err != nil {
			return err
		}
		old, err := listSigningKeys(ctx, tx, namespace)
		if err != nil {
			return err
		}
		now := c.now().UTC()
		tag, err := tx.Exec(ctx, `INSERT INTO terraform_signing_keys (namespace, fingerprint, first_seen, last_seen, accepted_by, reason)
			VALUES ($1, $2, $3, $3, $4, $5) ON CONFLICT DO NOTHING`, namespace, fingerprint, now, actor, reason)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		recorded := make([]string, len(old))
		for i, k := range old {
			recorded[i] = k.Fingerprint
		}
		return c.emit(ctx, tx, now, actor, "signing_key.accept", "terraform-namespace:"+namespace,
			map[string]any{"fingerprint": fingerprint, "reason": reason, "previous": recorded})
	})
}

// SetSigningKeyDigest records the digest of the armored key material seen for a pinned fingerprint.
func (c *Catalog) SetSigningKeyDigest(ctx context.Context, namespace, fingerprint string, d core.Digest) error {
	_, err := c.pool.Exec(ctx, `UPDATE terraform_signing_keys SET key_digest = $3 WHERE namespace = $1 AND fingerprint = $2`,
		namespace, strings.ToUpper(fingerprint), string(d))
	return mapErr(err)
}

// SigningKeys lists the pinned keys of a namespace, oldest first.
func (c *Catalog) SigningKeys(ctx context.Context, namespace string) ([]SigningKey, error) {
	return listSigningKeys(ctx, c.pool, namespace)
}

func listSigningKeys(ctx context.Context, q querier, namespace string) ([]SigningKey, error) {
	rows, err := q.Query(ctx, `SELECT namespace, fingerprint, first_seen, last_seen, key_digest, accepted_by, reason
		FROM terraform_signing_keys WHERE namespace = $1 ORDER BY first_seen, fingerprint`, namespace)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (k SigningKey, err error) {
		err = r.Scan(&k.Namespace, &k.Fingerprint, &k.FirstSeen, &k.LastSeen, &k.KeyDigest, &k.AcceptedBy, &k.Reason)
		return k, err
	})
	return out, mapErr(err)
}
