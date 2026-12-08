package provenance

import (
	"context"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform/upstream"
)

// KeyCatalog is the subset of *catalog.Catalog the key store needs.
type KeyCatalog interface {
	ObserveSigningKey(ctx context.Context, namespace, fingerprint string) (known []string, first bool, err error)
	AcceptSigningKey(ctx context.Context, namespace, fingerprint, actor, reason string) error
	SetSigningKeyDigest(ctx context.Context, namespace, fingerprint string, d core.Digest) error
}

// KeyStore pins Terraform signing-key fingerprints per namespace in PostgreSQL.
type KeyStore struct{ cat KeyCatalog }

var _ upstream.KeyStore = (*KeyStore)(nil)

func NewKeyStore(cat KeyCatalog) *KeyStore { return &KeyStore{cat: cat} }

func (k *KeyStore) Observe(ctx context.Context, namespace, fingerprint string) ([]string, bool, error) {
	return k.cat.ObserveSigningKey(ctx, namespace, fingerprint)
}

// AcceptKey pins fingerprint as an additional trusted signer of namespace after an operator
// verified a legitimate rotation out of band; the decision is audited.
func (k *KeyStore) AcceptKey(ctx context.Context, namespace, fingerprint, actor, reason string) error {
	return k.cat.AcceptSigningKey(ctx, namespace, fingerprint, actor, reason)
}

func (k *KeyStore) SetKeyDigest(ctx context.Context, namespace, fingerprint string, d core.Digest) error {
	return k.cat.SetSigningKeyDigest(ctx, namespace, fingerprint, d)
}
