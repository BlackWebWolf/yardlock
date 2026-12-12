package gomod

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// DefaultSumDB is the go command's default GOSUMDB: the verifier key of sum.golang.org and its URL.
const DefaultSumDB = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8 https://sum.golang.org"

const (
	maxSumDBBody = 1 << 20
	maxTiles     = 2048
)

// SumDB looks up go.sum lines in a checksum database, verifying the signed tree head and the record's
// inclusion proof (golang.org/x/mod/sumdb). Tree heads are remembered per process to detect forks.
type SumDB struct {
	Key  string // verifier key, "<name>+<hash>+<key>"
	Name string
	URL  string
	http *http.Client
	log  *slog.Logger

	mu     sync.Mutex
	latest []byte
	tiles  map[string][]byte
}

// ParseSumDB reads a GOSUMDB-style value: "<verifier key> [<url>]"; the URL defaults to https://<name>.
func ParseSumDB(s string, hc *http.Client, log *slog.Logger) (*SumDB, error) {
	f := strings.Fields(s)
	if len(f) == 0 || len(f) > 2 {
		return nil, fmt.Errorf("%w: checksum database %q: want \"<key> [<url>]\"", core.ErrInvalid, s)
	}
	v, err := note.NewVerifier(f[0])
	if err != nil {
		return nil, fmt.Errorf("%w: checksum database key: %v", core.ErrInvalid, err)
	}
	u := "https://" + v.Name()
	if len(f) == 2 {
		u = f[1]
	}
	if log == nil {
		log = slog.Default()
	}
	return &SumDB{Key: f[0], Name: v.Name(), URL: strings.TrimRight(u, "/"), http: hc, log: log, tiles: map[string][]byte{}}, nil
}

// Lookup returns the verified zip and go.mod hashes of path@version plus the raw lookup response they came from.
func (s *SumDB) Lookup(ctx context.Context, path, version string) (zipHash, modHash string, body []byte, err error) {
	ops := &sumOps{s: s, ctx: ctx}
	c := sumdb.NewClient(ops)
	zl, err := c.Lookup(path, version)
	if err != nil {
		return "", "", nil, ops.wrap(err)
	}
	ml, err := c.Lookup(path, version+"/go.mod")
	if err != nil {
		return "", "", nil, ops.wrap(err)
	}
	if len(ops.lookup) == 0 {
		return "", "", nil, fmt.Errorf("%w: checksum database answered no lookup for %s@%s", core.ErrUpstream, path, version)
	}
	if zipHash = hashOf(zl, path+" "+version+" "); zipHash == "" {
		return "", "", nil, fmt.Errorf("%w: checksum database has no zip hash for %s@%s", core.ErrNotFound, path, version)
	}
	if modHash = hashOf(ml, path+" "+version+"/go.mod "); modHash == "" {
		return "", "", nil, fmt.Errorf("%w: checksum database has no go.mod hash for %s@%s", core.ErrNotFound, path, version)
	}
	return zipHash, modHash, ops.lookup, nil
}

func hashOf(lines []string, prefix string) string {
	for _, l := range lines {
		if h, ok := strings.CutPrefix(l, prefix); ok && strings.HasPrefix(h, "h1:") {
			return h
		}
	}
	return ""
}

// sumOps serves one Lookup: it captures the lookup response and shares tree heads and tiles through SumDB.
type sumOps struct {
	s        *SumDB
	ctx      context.Context
	lookup   []byte
	notFound bool
	security string
}

func (o *sumOps) wrap(err error) error {
	switch {
	case o.security != "":
		return fmt.Errorf("%w: checksum database: %s", core.ErrDigestMismatch, o.security)
	case o.notFound:
		return fmt.Errorf("%w: %v", core.ErrNotFound, err)
	case errors.Is(err, core.ErrUpstream):
		return err
	}
	return fmt.Errorf("%w: checksum database: %v", core.ErrUpstream, err)
}

func (o *sumOps) ReadRemote(path string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(o.ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.s.URL+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := o.s.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		o.notFound = strings.HasPrefix(path, "/lookup/")
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("GET %s: %s: %s", path, resp.Status, strings.TrimSpace(string(b)))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: GET %s%s: %s", core.ErrUpstream, o.s.URL, path, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxSumDBBody+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	if len(b) > maxSumDBBody {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", core.ErrUpstream, path, maxSumDBBody)
	}
	if strings.HasPrefix(path, "/lookup/") {
		o.lookup = b
	}
	return b, nil
}

func (o *sumOps) ReadConfig(file string) ([]byte, error) {
	if file == "key" {
		return []byte(o.s.Key), nil
	}
	if file == o.s.Name+"/latest" {
		o.s.mu.Lock()
		defer o.s.mu.Unlock()
		return bytes.Clone(o.s.latest), nil
	}
	return nil, fmt.Errorf("unknown config %s", file)
}

func (o *sumOps) WriteConfig(file string, old, new []byte) error {
	if file != o.s.Name+"/latest" {
		return fmt.Errorf("unknown config %s", file)
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	if !bytes.Equal(old, o.s.latest) {
		return sumdb.ErrWriteConflict
	}
	o.s.latest = bytes.Clone(new)
	return nil
}

// ReadCache never answers lookups, so every Lookup reads (and captures) the response it verifies.
func (o *sumOps) ReadCache(file string) ([]byte, error) {
	if !strings.Contains(file, "/tile/") {
		return nil, os.ErrNotExist
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	if b, ok := o.s.tiles[file]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}

func (o *sumOps) WriteCache(file string, data []byte) {
	if !strings.Contains(file, "/tile/") {
		return
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	if len(o.s.tiles) >= maxTiles {
		clear(o.s.tiles)
	}
	o.s.tiles[file] = bytes.Clone(data)
}

func (o *sumOps) Log(msg string) { o.s.log.DebugContext(o.ctx, "sumdb", "msg", msg) }

func (o *sumOps) SecurityError(msg string) {
	o.security = msg
	o.s.log.ErrorContext(o.ctx, "checksum database security error", "sumdb", o.s.Name, "msg", msg)
}

// VerifyLookup checks a stored lookup response offline: the tree head must carry a valid signature by key and
// cover the record. It returns the go.sum lines of the record. The inclusion proof needs tiles and is not re-checked.
func VerifyLookup(body []byte, key string) ([]string, error) {
	v, err := note.NewVerifier(key)
	if err != nil {
		return nil, fmt.Errorf("checksum database key: %w", err)
	}
	id, text, treeMsg, err := tlog.ParseRecord(body)
	if err != nil {
		return nil, fmt.Errorf("lookup record: %w", err)
	}
	n, err := note.Open(treeMsg, note.VerifierList(v))
	if err != nil {
		return nil, fmt.Errorf("tree head signature: %w", err)
	}
	tree, err := tlog.ParseTree([]byte(n.Text))
	if err != nil {
		return nil, fmt.Errorf("tree head: %w", err)
	}
	if id < 0 || id >= tree.N {
		return nil, fmt.Errorf("record %d is outside the signed tree of size %d", id, tree.N)
	}
	return strings.Split(strings.TrimRight(string(text), "\n"), "\n"), nil
}

// SumLines returns the zip and go.mod hashes for path@version from go.sum lines.
func SumLines(lines []string, path, version string) (zipHash, modHash string) {
	return hashOf(lines, path+" "+version+" "), hashOf(lines, path+" "+version+"/go.mod ")
}

// HashMod is the go.sum "/go.mod" hash of a go.mod file.
func HashMod(data []byte) (string, error) {
	return dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	})
}

// HashZip is the go.sum hash of a module zip read from r; the zip is spooled to a temporary file.
func HashZip(r io.Reader, tmpDir string) (string, error) {
	f, err := os.CreateTemp(tmpDir, "yardlock-gomod-*.zip")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	h, err := dirhash.HashZip(f.Name(), dirhash.Hash1)
	if err != nil {
		return "", fmt.Errorf("%w: module zip: %v", core.ErrInvalid, err)
	}
	return h, nil
}

// Escape returns the escaped module path and version used in proxy and checksum database URLs.
func Escape(path, version string) (string, string, error) {
	ep, err := module.EscapePath(path)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	if version == "" {
		return ep, "", nil
	}
	ev, err := module.EscapeVersion(version)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	return ep, ev, nil
}
