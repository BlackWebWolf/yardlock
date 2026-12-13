// Package npm implements the npm registry protocol: upstream packument fetch and per-feed metadata filtering.
package npm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

const (
	DefaultUpstream    = "https://registry.npmjs.org"
	DefaultTimeout     = 30 * time.Second
	DefaultMaxMetadata = 64 << 20
	maxCached          = 128
)

var ErrTooLarge = errors.New("packument exceeds size limit")

var nameRe = regexp.MustCompile(`(?i)^(@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*$`)

// ValidName reports whether name is a well-formed npm package name, scoped or not.
func ValidName(name string) bool { return len(name) <= 214 && nameRe.MatchString(name) }

type cached struct {
	etag string
	body []byte
}

// Client fetches full packuments and revalidates them with If-None-Match.
type Client struct {
	Base        string
	HTTP        *http.Client
	Timeout     time.Duration
	MaxMetadata int64

	mu    sync.Mutex
	cache map[string]cached
}

func NewClient(base string) *Client {
	if base == "" {
		base = DefaultUpstream
	}
	return &Client{
		Base:        strings.TrimRight(base, "/"),
		HTTP:        upstreamhttp.Default(),
		Timeout:     DefaultTimeout,
		MaxMetadata: DefaultMaxMetadata,
		cache:       map[string]cached{},
	}
}

// PackumentURL is the upstream URL of name; the scope slash is encoded as npm expects.
func (c *Client) PackumentURL(name string) string {
	return c.Base + "/" + strings.Replace(url.PathEscape(name), "%2F", "%2f", 1)
}

// Packument returns the raw full packument and its ETag. A 404 maps to core.ErrNotFound.
func (c *Client) Packument(ctx context.Context, name string) (body []byte, etag string, err error) {
	if !ValidName(name) {
		return nil, "", fmt.Errorf("%w: package name %q", core.ErrInvalid, name)
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.PackumentURL(name), nil)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	req.Header.Set("Accept", "application/json")
	c.mu.Lock()
	prev, have := c.cache[name]
	c.mu.Unlock()
	if have {
		req.Header.Set("If-None-Match", prev.etag)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotModified && have:
		return prev.body, prev.etag, nil
	case resp.StatusCode == http.StatusNotFound:
		return nil, "", core.ErrNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, "", fmt.Errorf("%w: %s: %s", core.ErrUpstream, req.URL, resp.Status)
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, c.MaxMetadata+1))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	if int64(len(body)) > c.MaxMetadata {
		return nil, "", fmt.Errorf("%w: %s", ErrTooLarge, name)
	}
	etag = resp.Header.Get("ETag")
	if etag != "" {
		c.mu.Lock()
		if len(c.cache) >= maxCached {
			clear(c.cache)
		}
		c.cache[name] = cached{etag: etag, body: body}
		c.mu.Unlock()
	}
	return body, etag, nil
}

// Cached returns the last packument of name this client saw, or nil.
func (c *Client) Cached(name string) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cache[name].body
}
