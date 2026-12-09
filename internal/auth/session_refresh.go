package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

// GroupRefresher re-reads a subject's group membership at the IdP using its refresh token. It returns
// ErrIdPRefused when the IdP rejects the token or the subject, and an error wrapping errIdPUnavailable
// when the IdP cannot be reached.
type GroupRefresher interface {
	Refresh(ctx context.Context, subject, refreshToken string) (groups []string, nextRefreshToken string, err error)
}

var (
	ErrIdPRefused     = errors.New("auth: idp refused the refresh")
	errIdPUnavailable = errors.New("auth: idp unavailable")
)

func sealKey(key []byte) []byte { return macSign(key, []byte(refreshSealKeyDomain)) }

func gcmFor(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(sealKey(key))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// seal encrypts a refresh token under the current key, bound to the session's id hash.
func (m *SessionManager) seal(idHash, plain []byte) ([]byte, error) {
	g, err := gcmFor(m.Key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("auth: rand: %w", err)
	}
	return g.Seal(nonce, nonce, plain, idHash), nil
}

// open decrypts with the current key or any previous one.
func (m *SessionManager) open(idHash, blob []byte) ([]byte, error) {
	for _, k := range append([][]byte{m.Key}, m.PrevKeys...) {
		g, err := gcmFor(k)
		if err != nil || len(blob) < g.NonceSize() {
			continue
		}
		if p, err := g.Open(nil, blob[:g.NonceSize()], blob[g.NonceSize():], idHash); err == nil {
			return p, nil
		}
	}
	return nil, fmt.Errorf("%w: no usable refresh token", ErrIdPRefused)
}
