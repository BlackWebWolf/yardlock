package tfmodule

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

const (
	DefaultUpstream = "https://registry.terraform.io"
	maxMetadata     = 8 << 20
	upstreamTimeout = 30 * time.Second
)

// Upstream is a module registry client (registry.terraform.io, registry.opentofu.org or compatible).
type Upstream struct {
	Base string
	HTTP *http.Client

	mu      sync.Mutex
	modules *url.URL
}

func NewUpstream(base string) *Upstream {
	if base == "" {
		base = DefaultUpstream
	}
	return &Upstream{Base: strings.TrimRight(base, "/"), HTTP: upstreamhttp.Default()}
}

// Address is a module registry address without the host.
type Address struct{ Namespace, Name, System string }

func (a Address) String() string { return a.Namespace + "/" + a.Name + "/" + a.System }

// ParseName validates "<namespace>/<name>/<system>"; names are lower case.
func ParseName(s string) (Address, error) {
	parts := strings.Split(s, "/")
	if len(parts) != 3 {
		return Address{}, fmt.Errorf("%w: module %q: want <namespace>/<name>/<system>", core.ErrInvalid, s)
	}
	for _, p := range parts {
		if !validPart(p) {
			return Address{}, fmt.Errorf("%w: module %q: parts are lower-case letters, digits, '-' and '_'", core.ErrInvalid, s)
		}
	}
	return Address{parts[0], parts[1], parts[2]}, nil
}

func validPart(p string) bool {
	if p == "" || len(p) > 64 {
		return false
	}
	for _, c := range p {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (u *Upstream) modulesURL(ctx context.Context) (*url.URL, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.modules != nil {
		return u.modules, nil
	}
	disco := u.Base + "/.well-known/terraform.json"
	var d map[string]any
	if _, err := u.get(ctx, disco, &d); err != nil {
		return nil, err
	}
	s, _ := d["modules.v1"].(string)
	if s == "" {
		return nil, fmt.Errorf("%w: %s has no modules.v1", core.ErrUpstream, u.Base)
	}
	base, _ := url.Parse(disco)
	ref, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("%w: modules.v1: %v", core.ErrUpstream, err)
	}
	m := base.ResolveReference(ref)
	if !strings.HasSuffix(m.Path, "/") {
		m.Path += "/"
	}
	u.modules = m
	return m, nil
}

func (u *Upstream) endpoint(ctx context.Context, a Address, rest string) (string, error) {
	m, err := u.modulesURL(ctx)
	if err != nil {
		return "", err
	}
	return m.JoinPath(a.Namespace, a.Name, a.System, rest).String(), nil
}

// Versions lists the versions upstream publishes for a.
func (u *Upstream) Versions(ctx context.Context, a Address) ([]string, error) {
	ep, err := u.endpoint(ctx, a, "versions")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Modules []struct {
			Versions []struct {
				Version string `json:"version"`
			} `json:"versions"`
		} `json:"modules"`
	}
	if _, err := u.get(ctx, ep, &doc); err != nil {
		return nil, err
	}
	var out []string
	for _, m := range doc.Modules {
		for _, v := range m.Versions {
			if v.Version != "" {
				out = append(out, v.Version)
			}
		}
	}
	return out, nil
}

// Location returns the go-getter address of one version and the endpoint that returned it. Registries answer
// 204 with X-Terraform-Get or 200 with {"location": ...}; a relative address is resolved against the endpoint.
func (u *Upstream) Location(ctx context.Context, a Address, version string) (string, string, error) {
	m, err := u.modulesURL(ctx)
	if err != nil {
		return "", "", err
	}
	ep := m.JoinPath(a.Namespace, a.Name, a.System, version, "download").String()
	var doc struct {
		Location string `json:"location"`
	}
	hdr, err := u.get(ctx, ep, &doc)
	if err != nil {
		return "", ep, err
	}
	loc := hdr.Get("X-Terraform-Get")
	if loc == "" {
		loc = doc.Location
	}
	if loc == "" {
		return "", ep, fmt.Errorf("%w: %s returned no download location", core.ErrUpstream, ep)
	}
	return resolveLocation(ep, loc), ep, nil
}

// resolveLocation resolves a location starting with "/", "./" or "../" against the endpoint, as terraform does;
// any other location is a go-getter address and returned unchanged.
func resolveLocation(endpoint, loc string) string {
	if !strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "./") && !strings.HasPrefix(loc, "../") {
		return loc
	}
	base, err := url.Parse(endpoint)
	if err != nil {
		return loc
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return loc
	}
	return base.ResolveReference(ref).String()
}

// get decodes a JSON body into out when there is one; 204 is success with headers only.
func (u *Upstream) get(ctx context.Context, rawURL string, out any) (http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, upstreamTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := u.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNoContent:
		return resp.Header, nil
	case http.StatusNotFound:
		return nil, fmt.Errorf("%w: GET %s", core.ErrNotFound, rawURL)
	default:
		return nil, fmt.Errorf("%w: GET %s: %s", core.ErrUpstream, rawURL, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadata+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	if len(b) > maxMetadata {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", core.ErrUpstream, rawURL, maxMetadata)
	}
	if len(strings.TrimSpace(string(b))) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", core.ErrUpstream, rawURL, err)
		}
	}
	return resp.Header, nil
}
