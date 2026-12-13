// Package upstream is the client for a Terraform provider registry that
// verifies publisher checksums and GPG signatures and detects signing-key drift.
package upstream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

const (
	DefaultMaxDownload     = 1 << 30
	DefaultTimeout         = 30 * time.Second
	DefaultDownloadTimeout = 15 * time.Minute
	maxMetadata            = 8 << 20
)

var (
	ErrSignature = errors.New("SHA256SUMS signature invalid")
	ErrTooLarge  = errors.New("download exceeds size limit")
)

// ErrSigningKeyChanged means the verified signer differs from the key recorded for the namespace.
type ErrSigningKeyChanged struct {
	Namespace string
	Old       []string
	New       []string
}

func (e *ErrSigningKeyChanged) Error() string {
	return fmt.Sprintf("signing key for namespace %q changed: recorded %s, now %s",
		e.Namespace, strings.Join(e.Old, ","), strings.Join(e.New, ","))
}

type Client struct {
	Base            string
	HTTP            *http.Client
	Keys            KeyStore
	MaxDownload     int64
	Timeout         time.Duration
	DownloadTimeout time.Duration
}

func New(base string, keys KeyStore) *Client {
	return &Client{
		Base:            strings.TrimRight(base, "/"),
		HTTP:            upstreamhttp.Default(),
		Keys:            keys,
		MaxDownload:     DefaultMaxDownload,
		Timeout:         DefaultTimeout,
		DownloadTimeout: DefaultDownloadTimeout,
	}
}

type Platform struct{ OS, Arch string }

type VersionInfo struct {
	Version   string
	Protocols []string
	Platforms []Platform
}

// Download is a verified provider archive. FirstSighting means the signing key
// was recorded for the first time and should be audited by the caller.
type Download struct {
	Filename      string
	SHA256        string
	Size          int64
	SigningKeyID  string
	SigningKeyFpr string
	FirstSighting bool

	// Verified material, for persistence by the caller.
	SHA256SUMS   []byte
	Signature    []byte
	SigningKeys  []string // ASCII-armored keys the registry supplied
	InfoURL      string
	ShasumsURL   string
	SignatureURL string
}

type downloadInfo struct {
	Filename    string `json:"filename"`
	DownloadURL string `json:"download_url"`
	ShasumsURL  string `json:"shasums_url"`
	ShasumsSig  string `json:"shasums_signature_url"`
	Shasum      string `json:"shasum"`
	SigningKeys struct {
		GPG []struct {
			ASCIIArmor string `json:"ascii_armor"`
		} `json:"gpg_public_keys"`
	} `json:"signing_keys"`
}

func (c *Client) getJSON(ctx context.Context, u string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	body, err := c.get(ctx, u, maxMetadata)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%w: decode %s: %v", core.ErrUpstream, u, err)
	}
	return nil
}

func (c *Client) open(ctx context.Context, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w: %s", core.ErrNotFound, u)
	case resp.StatusCode != http.StatusOK:
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w: %s: status %d", core.ErrUpstream, u, resp.StatusCode)
	}
	return resp, nil
}

func (c *Client) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	resp, err := c.open(ctx, u)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w: %s", ErrTooLarge, u)
	}
	return b, nil
}

// ProvidersURL runs service discovery and returns the absolute providers.v1 base URL.
func (c *Client) ProvidersURL(ctx context.Context) (string, error) {
	var d map[string]string
	if err := c.getJSON(ctx, c.Base+"/.well-known/terraform.json", &d); err != nil {
		return "", err
	}
	p := d["providers.v1"]
	if p == "" {
		return "", fmt.Errorf("%w: registry has no providers.v1", core.ErrUpstream)
	}
	b, err := url.Parse(c.Base + "/")
	if err != nil {
		return "", fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	r, err := b.Parse(p)
	if err != nil {
		return "", fmt.Errorf("%w: providers.v1: %v", core.ErrUpstream, err)
	}
	return strings.TrimRight(r.String(), "/"), nil
}

func (c *Client) ListVersions(ctx context.Context, namespace, typ string) ([]VersionInfo, error) {
	base, err := c.ProvidersURL(ctx)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Versions []struct {
			Version   string   `json:"version"`
			Protocols []string `json:"protocols"`
			Platforms []struct {
				OS   string `json:"os"`
				Arch string `json:"arch"`
			} `json:"platforms"`
		} `json:"versions"`
	}
	if err := c.getJSON(ctx, fmt.Sprintf("%s/%s/%s/versions", base, url.PathEscape(namespace), url.PathEscape(typ)), &resp); err != nil {
		return nil, err
	}
	out := make([]VersionInfo, 0, len(resp.Versions))
	for _, v := range resp.Versions {
		vi := VersionInfo{Version: v.Version, Protocols: v.Protocols}
		for _, p := range v.Platforms {
			vi.Platforms = append(vi.Platforms, Platform{OS: p.OS, Arch: p.Arch})
		}
		out = append(out, vi)
	}
	return out, nil
}

// UpstreamVersions maps ListVersions output to core types.
func UpstreamVersions(vs []VersionInfo) []core.UpstreamVersion {
	out := make([]core.UpstreamVersion, len(vs))
	for i, v := range vs {
		out[i] = core.UpstreamVersion{Name: v.Version}
	}
	return out
}

// Fetch verifies the SHA256SUMS signature and the archive checksum, then
// streams the archive into dst. Signature and listing are checked before any
// archive byte is downloaded; the archive hash is checked after, so on error
// the caller must discard what was written to dst.
func (c *Client) Fetch(ctx context.Context, namespace, typ, version string, p Platform, dst io.Writer) (*Download, error) {
	base, err := c.ProvidersURL(ctx)
	if err != nil {
		return nil, err
	}
	var info downloadInfo
	u := fmt.Sprintf("%s/%s/%s/%s/download/%s/%s", base,
		url.PathEscape(namespace), url.PathEscape(typ), url.PathEscape(version), url.PathEscape(p.OS), url.PathEscape(p.Arch))
	if err := c.getJSON(ctx, u, &info); err != nil {
		return nil, err
	}
	if info.Filename == "" || info.DownloadURL == "" || info.ShasumsURL == "" || info.ShasumsSig == "" || info.Shasum == "" {
		return nil, fmt.Errorf("%w: incomplete download info for %s/%s %s", core.ErrUpstream, namespace, typ, version)
	}
	want := strings.ToLower(info.Shasum)

	sums, sig, err := c.fetchSums(ctx, info)
	if err != nil {
		return nil, err
	}
	var keyring openpgp.EntityList
	var armored []string
	for _, k := range info.SigningKeys.GPG {
		armored = append(armored, k.ASCIIArmor)
		el, err := openpgp.ReadArmoredKeyRing(strings.NewReader(k.ASCIIArmor))
		if err != nil {
			return nil, fmt.Errorf("%w: unreadable signing key: %v", ErrSignature, err)
		}
		keyring = append(keyring, el...)
	}
	signer, err := VerifySignature(keyring, bytes.NewReader(sums), sig)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignature, err)
	}

	listed, ok := ParseSums(sums)[info.Filename]
	if !ok {
		return nil, fmt.Errorf("%w: %s not listed in SHA256SUMS", core.ErrDigestMismatch, info.Filename)
	}
	if listed != want {
		return nil, fmt.Errorf("%w: SHA256SUMS has %s, registry reports %s for %s", core.ErrDigestMismatch, listed, want, info.Filename)
	}

	fpr := fmt.Sprintf("%X", signer.PrimaryKey.Fingerprint)
	known, first, err := c.Keys.Observe(ctx, namespace, fpr)
	if err != nil {
		return nil, fmt.Errorf("key store: %w", err)
	}
	if !first && !containsFold(known, fpr) {
		return nil, &ErrSigningKeyChanged{Namespace: namespace, Old: known, New: []string{fpr}}
	}

	size, got, err := c.stream(ctx, info.DownloadURL, dst)
	if err != nil {
		return nil, err
	}
	if got != want {
		return nil, fmt.Errorf("%w: archive sha256 %s, expected %s", core.ErrDigestMismatch, got, want)
	}
	return &Download{
		Filename:      info.Filename,
		SHA256:        got,
		Size:          size,
		SigningKeyID:  signer.PrimaryKey.KeyIdString(),
		SigningKeyFpr: fpr,
		FirstSighting: first,
		SHA256SUMS:    sums,
		Signature:     sig,
		SigningKeys:   armored,
		InfoURL:       u,
		ShasumsURL:    info.ShasumsURL,
		SignatureURL:  info.ShasumsSig,
	}, nil
}

func (c *Client) fetchSums(ctx context.Context, info downloadInfo) (sums, sig []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	if sums, err = c.get(ctx, info.ShasumsURL, maxMetadata); err != nil {
		return nil, nil, err
	}
	if sig, err = c.get(ctx, info.ShasumsSig, maxMetadata); err != nil {
		return nil, nil, err
	}
	return sums, sig, nil
}

func (c *Client) stream(ctx context.Context, u string, dst io.Writer) (int64, string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.DownloadTimeout)
	defer cancel()
	resp, err := c.open(ctx, u)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.ContentLength > c.MaxDownload {
		return 0, "", fmt.Errorf("%w: %d bytes announced, limit %d", ErrTooLarge, resp.ContentLength, c.MaxDownload)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(resp.Body, c.MaxDownload+1))
	if err != nil {
		return n, "", fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	if n > c.MaxDownload {
		return n, "", fmt.Errorf("%w: limit %d", ErrTooLarge, c.MaxDownload)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// VerifySignature checks a detached (armored or binary) signature and returns the signer.
func VerifySignature(keyring openpgp.EntityList, signed io.Reader, sig []byte) (*openpgp.Entity, error) {
	if len(keyring) == 0 {
		return nil, errors.New("registry supplied no signing keys")
	}
	if bytes.HasPrefix(bytes.TrimSpace(sig), []byte("-----BEGIN")) {
		return openpgp.CheckArmoredDetachedSignature(keyring, signed, bytes.NewReader(sig), nil)
	}
	return openpgp.CheckDetachedSignature(keyring, signed, bytes.NewReader(sig), nil)
}

// ParseSums maps file name to lower-case sha256 from SHA256SUMS content.
func ParseSums(b []byte) map[string]string {
	m := map[string]string{}
	for line := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			m[strings.TrimPrefix(f[1], "*")] = strings.ToLower(f[0])
		}
	}
	return m
}

func containsFold(ss []string, s string) bool {
	for _, x := range ss {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}
