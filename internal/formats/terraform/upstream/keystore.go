package upstream

import (
	"context"
	"slices"
	"strings"
	"sync"
)

// KeyStore remembers which signing keys were seen per provider namespace.
type KeyStore interface {
	// Observe records fingerprint on first sighting for namespace (first=true).
	// If other keys are already recorded and fingerprint is not among them,
	// nothing is stored and the recorded fingerprints are returned.
	Observe(ctx context.Context, namespace, fingerprint string) (known []string, first bool, err error)
}

type MemoryKeyStore struct {
	mu   sync.Mutex
	keys map[string][]string
}

func NewMemoryKeyStore() *MemoryKeyStore {
	return &MemoryKeyStore{keys: map[string][]string{}}
}

func (m *MemoryKeyStore) Observe(_ context.Context, namespace, fingerprint string) ([]string, bool, error) {
	fingerprint = strings.ToUpper(fingerprint)
	m.mu.Lock()
	defer m.mu.Unlock()
	known := m.keys[namespace]
	if len(known) == 0 {
		m.keys[namespace] = []string{fingerprint}
		return nil, true, nil
	}
	return slices.Clone(known), false, nil
}

// Trust adds fingerprint to the accepted keys of namespace (explicit rotation approval).
func (m *MemoryKeyStore) Trust(namespace, fingerprint string) {
	fingerprint = strings.ToUpper(fingerprint)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.Contains(m.keys[namespace], fingerprint) {
		m.keys[namespace] = append(m.keys[namespace], fingerprint)
	}
}
