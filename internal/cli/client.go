package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/lockfile"
)

const maxResponse = 64 << 20

// APIError is the server's Error JSON plus the HTTP status.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("server returned %d %s: %s", e.Status, e.Code, e.Message)
}

type netError struct{ err error }

func (e *netError) Error() string { return e.err.Error() }
func (e *netError) Unwrap() error { return e.err }

type client struct {
	base  string
	token string
	hc    *http.Client
}

func (r *runner) api() (*client, error) {
	if r.client != nil {
		return r.client, nil
	}
	switch {
	case r.o.url == "":
		return nil, usagef("server URL is required (--url or YARDLOCK_URL)")
	case r.o.token == "":
		return nil, usagef("API token is required (--token or YARDLOCK_TOKEN)")
	}
	u, err := url.Parse(r.o.url)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, usagef("invalid server URL: expected http(s)://host[:port] without credentials")
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, usagef("refusing to send the token over plain http to %s; use https", u.Hostname())
	}
	r.client = &client{base: strings.TrimRight(u.String(), "/") + "/api/v1", token: r.o.token, hc: r.env.HTTP}
	return r.client, nil
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// do sends the request and returns the raw 2xx body.
func (c *client) do(ctx context.Context, method, path string, q url.Values, body any) (json.RawMessage, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	full := c.base + path
	if len(q) > 0 {
		full += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, full, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("%s %s: %w", method, path, &netError{err})
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, &netError{err})
	}
	if resp.StatusCode >= 400 {
		ae := &APIError{Status: resp.StatusCode, Code: "internal", Message: http.StatusText(resp.StatusCode)}
		var e struct{ Code, Message string }
		if json.Unmarshal(data, &e) == nil && e.Code != "" {
			ae.Code, ae.Message = e.Code, e.Message
		}
		return nil, ae
	}
	return data, nil
}

func fetch[T any](ctx context.Context, r *runner, method, path string, q url.Values, body any) (T, json.RawMessage, error) {
	var v T
	c, err := r.api()
	if err != nil {
		return v, nil, err
	}
	raw, err := c.do(ctx, method, path, q, body)
	if err != nil {
		return v, nil, err
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return v, nil, fmt.Errorf("%s %s: malformed response: %w", method, path, err)
	}
	return v, raw, nil
}

func exitCode(err error) int {
	var ae *APIError
	if errors.As(err, &ae) {
		switch ae.Code {
		case "unauthenticated", "forbidden", "self_approval":
			return ExitAuth
		case "not_found":
			return ExitNotFound
		case "invalid":
			return ExitInvalid
		case "already_exists", "invalid_transition", "not_approved", "digest_mismatch", "conflict":
			return ExitConflict
		}
		switch ae.Status {
		case http.StatusUnauthorized, http.StatusForbidden:
			return ExitAuth
		case http.StatusNotFound:
			return ExitNotFound
		case http.StatusBadRequest:
			return ExitInvalid
		case http.StatusConflict:
			return ExitConflict
		}
		return ExitServer
	}
	var ne *netError
	switch {
	case errors.As(err, &ne):
		return ExitServer
	case errors.Is(err, core.ErrInvalid), errors.Is(err, lockfile.ErrUnsupported):
		return ExitInvalid
	}
	return ExitFailure
}
