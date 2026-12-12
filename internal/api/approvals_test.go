package api

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"slices"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

var dave = core.Principal{Subject: "oidc:dave", Display: "Dave", Groups: []string{"sandbox-approvers"}}

func (f *fakeCatalog) ListRequestsByFeed(ctx context.Context, feed string, flt core.RequestFilter) ([]core.Request, string, error) {
	all, _, err := f.ListRequests(ctx, core.RequestFilter{Requester: flt.Requester, Statuses: flt.Statuses, Page: core.Page{Limit: 1000}})
	var out []core.Request
	for _, r := range all {
		if slices.Contains(r.Feeds, feed) {
			out = append(out, r)
		}
	}
	return out, "", err
}

func (f *fakeCatalog) ApprovalQueue(_ context.Context, q catalog.QueueQuery) ([]catalog.QueueEntry, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []catalog.QueueEntry
	for _, r := range f.requests {
		if r.Status != core.RequestReview || r.RequestedBy(q.ExcludeRequester) {
			continue
		}
		hdr := *r
		hdr.Items = nil
		for _, it := range r.Items {
			feeds := r.ItemFeeds(it)
			covered := !slices.ContainsFunc(feeds, func(x string) bool { return !slices.Contains(q.Feeds, x) })
			if covered && it.Status == core.ItemPending && fmt.Sprint(it.ID) > q.Page.Cursor {
				out = append(out, catalog.QueueEntry{Request: hdr, Item: it})
			}
		}
	}
	slices.SortFunc(out, func(a, b catalog.QueueEntry) int { return int(a.Item.ID - b.Item.ID) })
	next := ""
	if q.Page.Limit > 0 && len(out) > q.Page.Limit {
		out = out[:q.Page.Limit]
		next = fmt.Sprint(out[len(out)-1].Item.ID)
	}
	return out, next, nil
}

func (f *fakeCatalog) Promotable(_ context.Context, q catalog.PromotableQuery) ([]catalog.PromotableEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	src := slices.IndexFunc(f.feeds, func(x core.Feed) bool { return x.Name == q.Source })
	dst := slices.IndexFunc(f.feeds, func(x core.Feed) bool { return x.Name == q.Target })
	var out []catalog.PromotableEntry
	for id := core.ID(1); int(id) <= len(f.versions); id++ {
		v := f.versions[id]
		if v.State == core.StateApproved && f.approvals[[2]core.ID{f.feeds[src].ID, id}] && !f.approvals[[2]core.ID{f.feeds[dst].ID, id}] {
			out = append(out, catalog.PromotableEntry{Version: *v, InSourceSince: t0})
		}
	}
	return out, nil
}

// review moves a request into needs_review.
func (f *fixture) review(t *testing.T, id int64) {
	t.Helper()
	noErr(t, f.cat.SetRequestStatus(context.Background(), core.ID(id), core.RequestReview))
}

type queueOut struct {
	NextCursor string `json:"next_cursor"`
	Items      []struct {
		RequestID int64  `json:"request_id"`
		Kind      string `json:"kind"`
		Requester struct {
			Subject string `json:"subject"`
		} `json:"requester"`
		Item struct {
			ID      int64 `json:"id"`
			Version struct {
				Version string         `json:"version"`
				Scan    map[string]any `json:"scan"`
			} `json:"version"`
		} `json:"item"`
	} `json:"items"`
}

func TestApprovalQueue(t *testing.T) {
	f := newFixture(t)
	first := f.createLegacy(t, []string{"prod"}, "1.0.0")
	second := f.createLegacy(t, []string{"prod"}, "2.0.0", "2.1.0")
	both := f.createLegacy(t, []string{"prod", "staging"}, "3.0.0")
	scanning := f.createLegacy(t, []string{"prod"}, "4.0.0") // stays open
	chain := f.create(t, []string{"prod"}, "6.0.0")          // its sandbox step is up
	for _, r := range []reqOut{first, second, both, chain} {
		f.review(t, r.ID)
	}

	get := func(who caller, query string) (queueOut, int) {
		t.Helper()
		res := f.env.do(who, "GET", "/approvals/queue"+query, nil)
		var q queueOut
		if res.status == http.StatusOK {
			res.json(t, &q)
		}
		return q, res.status
	}

	// alice requested everything: her own requests never show up, even though she approves prod.
	if q, st := get(asUser(alice), ""); st != 200 || len(q.Items) != 0 {
		t.Fatalf("own requests listed: %d %+v", st, q)
	}
	// a non-approver gets an empty list, not an error.
	if q, st := get(asUser(bob), ""); st != 200 || len(q.Items) != 0 {
		t.Fatalf("non-approver: %d %+v", st, q)
	}
	if q, st := get(asPipeline("42"), ""); st != 200 || len(q.Items) != 0 {
		t.Fatalf("pipeline: %d %+v", st, q)
	}
	if _, st := get(nil, ""); st != 401 {
		t.Fatalf("anonymous: %d", st)
	}

	q, st := get(asUser(carol), "")
	if st != 200 || len(q.Items) != 4 {
		t.Fatalf("carol queue: %d %+v", st, q)
	}
	for _, it := range q.Items {
		if it.Requester.Subject == carol.Subject || it.RequestID == scanning.ID || it.Kind != "normal" || it.Item.Version.Scan == nil {
			t.Fatalf("bad entry %+v", it)
		}
	}

	// dave approves only sandbox: only the chain request's sandbox step qualifies.
	if q, _ := get(asUser(dave), ""); len(q.Items) != 1 || q.Items[0].RequestID != chain.ID {
		t.Fatalf("dave: %+v", q)
	}

	// carol's own request is hidden from her, and paging walks the rest.
	f.cat.addVersion("5.0.0", core.StateNeedsReview)
	res := f.env.do(asUser(carol), "POST", "/requests", map[string]any{"items": []any{ref("5.0.0")}, "feeds": []string{"prod"}, "reason": "mine"})
	var mine reqOut
	res.json(t, &mine)
	f.review(t, mine.ID)
	var seen []int64
	cursor := ""
	for range 10 {
		page, st := get(asUser(carol), "?limit=3&cursor="+cursor)
		if st != 200 {
			t.Fatalf("page: %d", st)
		}
		for _, it := range page.Items {
			if it.RequestID == mine.ID {
				t.Fatal("own request in queue")
			}
			seen = append(seen, it.Item.ID)
		}
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	if len(seen) != 4 || !slices.IsSorted(seen) {
		t.Fatalf("paged %v", seen)
	}
}

type promotableOut struct {
	Items []struct {
		Version struct {
			Version string `json:"version"`
		} `json:"version"`
		SourceFeed    string `json:"source_feed"`
		InSourceSince string `json:"in_source_since"`
	} `json:"items"`
}

func TestPromotableEndpoint(t *testing.T) {
	f := newFixture(t)
	a := f.cat.addVersion("1.0.0", core.StateApproved)
	b := f.cat.addVersion("2.0.0", core.StateApproved)
	c := f.cat.addVersion("3.0.0", core.StateApproved)
	f.cat.addVersion("4.0.0", core.StateRevoked)
	f.cat.approvals[[2]core.ID{2, a}] = true
	f.cat.approvals[[2]core.ID{2, b}] = true
	f.cat.approvals[[2]core.ID{3, b}] = true // already in prod
	f.cat.approvals[[2]core.ID{1, c}] = true // sandbox only

	res := f.env.do(asUser(carol), "GET", "/approvals/promotable?feed=prod", nil)
	var out promotableOut
	res.json(t, &out)
	if res.status != 200 || len(out.Items) != 1 || out.Items[0].Version.Version != "1.0.0" || out.Items[0].SourceFeed != "staging" {
		t.Fatalf("prod promotable: %d %s", res.status, res.body)
	}
	if res := f.env.do(asUser(carol), "GET", "/approvals/promotable?feed=staging", nil); res.status != 200 {
		t.Fatalf("staging: %d %s", res.status, res.body)
	}
	for name, tc := range map[string]struct {
		who    caller
		query  string
		status int
	}{
		"non-approver": {asUser(bob), "?feed=prod", 403},
		"wrong feed":   {asUser(alice), "?feed=staging", 403},
		"unknown":      {asUser(carol), "?feed=nope", 404},
		"no source":    {asUser(dave), "?feed=sandbox", 400},
		"anonymous":    {nil, "?feed=prod", 401},
	} {
		if res := f.env.do(tc.who, "GET", "/approvals/promotable"+tc.query, nil); res.status != tc.status {
			t.Errorf("%s: %d %s", name, res.status, res.body)
		}
	}
	if res := f.env.do(asUser(carol), "GET", "/approvals/promotable", nil, true); res.status != 400 {
		t.Errorf("missing feed: %d", res.status)
	}
}

func TestListRequestsFeedFilter(t *testing.T) {
	f := newFixture(t)
	f.createLegacy(t, []string{"prod"}, "1.0.0")
	f.createLegacy(t, []string{"staging"}, "2.0.0")
	f.createLegacy(t, []string{"prod", "staging"}, "3.0.0")
	var out struct {
		Items []reqOut `json:"items"`
	}
	res := f.env.do(asUser(bob), "GET", "/requests?feed=staging", nil)
	res.json(t, &out)
	if res.status != 200 || len(out.Items) != 2 {
		t.Fatalf("feed filter: %d %s", res.status, res.body)
	}
	if res := f.env.do(asUser(bob), "GET", "/requests?feed=nope", nil); res.status != 404 {
		t.Fatalf("unknown feed: %d", res.status)
	}
}

func multipartFile(t *testing.T, field, filename string, data []byte) (string, []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name=%q; filename=%q`, field, filename))
	h.Set("Content-Type", "application/octet-stream")
	w, err := mw.CreatePart(h)
	noErr(t, err)
	_, err = w.Write(data)
	noErr(t, err)
	noErr(t, mw.Close())
	return mw.FormDataContentType(), buf.Bytes()
}

const npmLock = `{"lockfileVersion":3,"packages":{"":{"name":"x"},
 "node_modules/lodash":{"version":"4.17.21","integrity":"sha512-abc"},
 "node_modules/a/node_modules/lodash":{"version":"4.17.21","integrity":"sha512-abc"},
 "node_modules/left-pad":{"version":"1.3.0"}}}`

type parseOut struct {
	Filename string `json:"filename"`
	Items    []struct {
		Format  string `json:"format"`
		Package string `json:"package"`
		Version string `json:"version"`
	} `json:"items"`
	Warnings []struct {
		Source  string `json:"source"`
		Message string `json:"message"`
	} `json:"warnings"`
}

func TestParseLockfile(t *testing.T) {
	f := newFixture(t)
	ctype, body := multipartFile(t, "file", "web/package-lock.json", []byte(npmLock))
	res := f.env.send(asUser(bob), "POST", "/requests/parse", ctype, body)
	var out parseOut
	res.json(t, &out)
	if res.status != 200 || out.Filename != "package-lock.json" || len(out.Items) != 2 || out.Items[0].Format != "npm" {
		t.Fatalf("multipart: %d %s", res.status, res.body)
	}
	if len(f.cat.requests) != 0 {
		t.Fatal("parse created a request")
	}

	res = f.env.send(asToken(core.Principal{Subject: "token:ci", Kind: core.PrincipalToken}), "POST", "/requests/parse?filename=Dockerfile",
		"application/octet-stream", []byte("FROM node:20\nFROM scratch\n"))
	out = parseOut{}
	res.json(t, &out)
	if res.status != 200 || len(out.Items) != 1 || out.Items[0].Format != "oci" || len(out.Warnings) == 0 {
		t.Fatalf("raw dockerfile: %d %s", res.status, res.body)
	}

	for name, tc := range map[string]struct {
		query string
		body  []byte
		want  int
	}{
		"unsupported name": {"?filename=notes.txt", []byte("x"), 400},
		"no filename":      {"", []byte("x"), 400},
		"malformed lock":   {"?filename=package-lock.json", []byte("{"), 400},
		"too large":        {"?filename=package-lock.json", bytes.Repeat([]byte(" "), 5<<20+10), 413},
	} {
		if res := f.env.send(asUser(bob), "POST", "/requests/parse"+tc.query, "application/octet-stream", tc.body); res.status != tc.want {
			t.Errorf("%s: %d %s", name, res.status, res.body)
		}
	}
	ctype, body = multipartFile(t, "other", "package-lock.json", []byte(npmLock))
	if res := f.env.send(asUser(bob), "POST", "/requests/parse", ctype, body, true); res.status != 400 {
		t.Errorf("missing file part: %d %s", res.status, res.body)
	}
	if res := f.env.send(nil, "POST", "/requests/parse?filename=package-lock.json", "application/octet-stream", []byte(npmLock)); res.status != 401 {
		t.Errorf("anonymous: %d", res.status)
	}
	ctype, body = multipartFile(t, "file", "package-lock.json", bytes.Repeat([]byte(" "), 5<<20+10))
	if res := f.env.send(asUser(bob), "POST", "/requests/parse", ctype, body); res.status != 413 {
		t.Errorf("large multipart: %d", res.status)
	}
}
