package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

var DefaultAuditGroups = []string{"auditor", "admin"}

func (a *API) requireAuditGroup(r *http.Request) error {
	p, err := principal(r)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(p.Groups, func(g string) bool { return slices.Contains(a.auditGroups, g) }) {
		return forbidden("audit access requires one of the groups: " + strings.Join(a.auditGroups, ", "))
	}
	return nil
}

func (a *API) requireAuditor(r *http.Request) error {
	if err := a.requireAuditGroup(r); err != nil {
		return err
	}
	if a.audit == nil {
		return &apiError{http.StatusNotFound, "not_found", "audit log not configured"}
	}
	return nil
}

func seqParam(r *http.Request, name string) (int64, error) {
	s := r.URL.Query().Get(name)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 1 {
		return 0, badRequest(name + " must be a positive integer")
	}
	return n, nil
}

func (a *API) exportAudit(w http.ResponseWriter, r *http.Request) {
	if err := a.requireAuditor(r); err != nil {
		a.fail(w, r, err)
		return
	}
	from, err := seqParam(r, "from_seq")
	if err != nil {
		a.fail(w, r, err)
		return
	}
	to, err := seqParam(r, "to_seq")
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if to != 0 && from > to {
		a.fail(w, r, badRequest("from_seq must not exceed to_seq"))
		return
	}
	sw := &lazyWriter{w: w}
	if err := a.audit.Export(r.Context(), from, to, sw); err != nil {
		if !sw.started {
			a.fail(w, r, err)
			return
		}
		a.log.ErrorContext(r.Context(), "audit export aborted", "err", err)
		return
	}
	if !sw.started {
		w.Header().Set("Content-Type", "application/x-ndjson")
	}
}

// lazyWriter sets the NDJSON content type on the first event, so an early failure can still be a JSON error.
type lazyWriter struct {
	w       http.ResponseWriter
	started bool
}

func (l *lazyWriter) Write(b []byte) (int, error) {
	if !l.started {
		l.started = true
		l.w.Header().Set("Content-Type", "application/x-ndjson")
	}
	return l.w.Write(b)
}

// headTracker keeps the last exported line's seq and hash without holding the log in memory.
type headTracker struct {
	buf  bytes.Buffer
	seq  int64
	hash string
}

func (h *headTracker) Write(b []byte) (int, error) {
	h.buf.Write(b)
	for {
		i := bytes.IndexByte(h.buf.Bytes(), '\n')
		if i < 0 {
			return len(b), nil
		}
		var l struct {
			Seq  int64  `json:"seq"`
			Hash string `json:"hash"`
		}
		if err := json.Unmarshal(h.buf.Next(i+1), &l); err == nil {
			h.seq, h.hash = l.Seq, l.Hash
		}
	}
}

func (a *API) verifyAudit(w http.ResponseWriter, r *http.Request) {
	if err := a.requireAuditor(r); err != nil {
		a.fail(w, r, err)
		return
	}
	out := map[string]any{"ok": true}
	if err := a.audit.Verify(r.Context(), 0, 0); err != nil {
		if !errors.Is(err, core.ErrAuditChainBroken) {
			a.fail(w, r, err)
			return
		}
		out["ok"] = false
		var be *audit.BrokenError
		if errors.As(err, &be) {
			out["first_bad_seq"] = be.Seq
		}
	}
	var h headTracker
	if err := a.audit.Export(r.Context(), 0, 0, &h); err != nil {
		a.fail(w, r, err)
		return
	}
	out["head_seq"] = h.seq
	if h.hash != "" {
		out["head_hash"] = h.hash
	}
	writeJSON(w, http.StatusOK, out)
}
