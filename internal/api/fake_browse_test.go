package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

func (f *fakeCatalog) FeedApprovals(_ context.Context, vid core.ID) ([]core.FeedApproval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []core.FeedApproval
	for k, ok := range f.approvals {
		if !ok || k[1] != vid {
			continue
		}
		ap := core.FeedApproval{FeedID: k[0], VersionID: vid, ApprovedAt: t0}
		for _, fd := range f.feeds {
			if fd.ID == k[0] {
				ap.FeedName = fd.Name
				if fd.PromotesFrom != nil && f.approvals[[2]core.ID{*fd.PromotesFrom, vid}] {
					ap.PromotedFrom = fd.PromotesFrom
				}
			}
		}
		if f.versions[vid].State != core.StateApproved {
			at := t0
			ap.RevokedAt = &at
		}
		out = append(out, ap)
	}
	slices.SortFunc(out, func(a, b core.FeedApproval) int { return int(a.FeedID - b.FeedID) })
	return out, nil
}

func (f *fakeCatalog) ListAliases(context.Context, core.ID) ([]core.VersionAlias, error) {
	return nil, nil
}

// browseCatalog adds package browsing with offset cursors on top of fakeCatalog.
type browseCatalog struct {
	*fakeCatalog
	pkgs    []core.Package
	aliases []core.VersionAlias
}

func page[T any](all []T, p core.Page) ([]T, string, error) {
	off := 0
	if p.Cursor != "" {
		n, err := strconv.Atoi(p.Cursor)
		if err != nil {
			return nil, "", fmt.Errorf("%w: cursor", core.ErrInvalid)
		}
		off = n
	}
	end := min(off+p.Limit, len(all))
	next := ""
	if end < len(all) {
		next = strconv.Itoa(end)
	}
	return all[min(off, len(all)):end], next, nil
}

func (b *browseCatalog) SearchPackages(_ context.Context, fl core.PackageFilter) ([]core.Package, string, error) {
	var all []core.Package
	for _, p := range b.pkgs {
		if (fl.Format == "" || p.Ref.Format == fl.Format) && strings.Contains(p.Ref.Name, fl.Query) {
			all = append(all, p)
		}
	}
	return page(all, fl.Page)
}

func (b *browseCatalog) GetPackage(_ context.Context, ref core.PackageRef) (core.Package, error) {
	for _, p := range b.pkgs {
		if p.Ref == ref {
			return p, nil
		}
	}
	return core.Package{}, core.ErrNotFound
}

func (b *browseCatalog) ListAliases(context.Context, core.ID) ([]core.VersionAlias, error) {
	return b.aliases, nil
}

func (b *browseCatalog) ListVersions(_ context.Context, fl core.VersionFilter) ([]core.Version, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var all []core.Version
	for id := core.ID(1); int(id) <= len(b.versions); id++ {
		v := *b.versions[id]
		if v.PackageID != fl.PackageID || (len(fl.States) > 0 && !slices.Contains(fl.States, v.State)) {
			continue
		}
		if fl.Feed != "" {
			fd, _ := b.GetFeed(context.Background(), fl.Feed)
			if !b.approvals[[2]core.ID{fd.ID, v.ID}] || v.State != core.StateApproved {
				continue
			}
		}
		all = append(all, v)
	}
	return page(all, fl.Page)
}

type fakeAudit struct {
	n      int
	broken int64
}

func (a *fakeAudit) Append(context.Context, core.AuditEvent) (core.AuditEvent, error) {
	return core.AuditEvent{}, nil
}

func (a *fakeAudit) Verify(context.Context, int64, int64) error {
	if a.broken > 0 {
		return &audit.BrokenError{Seq: a.broken, Reason: "hash mismatch"}
	}
	return nil
}

func (a *fakeAudit) Export(_ context.Context, from, to int64, w io.Writer) error {
	enc := json.NewEncoder(w)
	for i := 1; i <= a.n; i++ {
		if int64(i) < from || (to > 0 && int64(i) > to) {
			continue
		}
		prev := bytes.Repeat([]byte{byte(i - 1)}, 32)
		hash := bytes.Repeat([]byte{byte(i)}, 32)
		if err := enc.Encode(map[string]any{"seq": i, "at": "2026-12-08T10:00:00.000000Z", "actor": "system:policy",
			"action": "request.create", "subject": "request:1", "data": map[string]any{},
			"prev_hash": fmt.Sprintf("%x", prev), "hash": fmt.Sprintf("%x", hash)}); err != nil {
			return err
		}
	}
	return nil
}
