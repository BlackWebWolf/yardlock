package cli

import (
	"context"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/lockfile"
)

const fanout = 8

// parallel runs fn for every index with bounded concurrency and returns the first error.
func parallel(ctx context.Context, n int, fn func(ctx context.Context, i int) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg   sync.WaitGroup
		once sync.Once
		err  error
		sem  = make(chan struct{}, fanout)
	)
	for i := range n {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if e := fn(ctx, i); e != nil {
				once.Do(func() { err = e; cancel() })
			}
		}()
	}
	wg.Wait()
	return err
}

func (r *runner) listVersions(ctx context.Context, format, name, feed string, states []string) ([]version, error) {
	var out []version
	cursor := ""
	for {
		q := url.Values{"limit": {"500"}}
		if feed != "" {
			q.Set("feed", feed)
		}
		if len(states) > 0 {
			q.Set("state", strings.Join(states, ","))
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		p, _, err := fetch[page[version]](ctx, r, "GET", "/packages/"+format+"/"+url.PathEscape(name)+"/versions", q, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Items...)
		if p.NextCursor == "" {
			return out, nil
		}
		cursor = p.NextCursor
	}
}

func isNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == "not_found"
}

type diffEntry struct {
	Format  string `json:"format"`
	Package string `json:"package"`
	Version string `json:"version"`
	Status  string `json:"status"` // approved, pending, missing
	Detail  string `json:"detail,omitempty"`
}

var diffSpec = spec{
	name: "diff", summary: "compare a lockfile with a feed (exit 1 if anything is missing)", usage: "<lockfile> --feed prod [--all]",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.Var(&o.feeds, "feed", "feed to compare against (required)")
		fs.BoolVar(&o.all, "all", false, "also list approved entries")
	},
	run: func(ctx context.Context, r *runner, pos []string) error {
		if len(pos) != 1 || len(r.o.feeds) != 1 {
			return usagef("expected <lockfile> and exactly one --feed")
		}
		feed := r.o.feeds[0]
		entries, sum, err := r.diffLockfile(ctx, pos[0], feed, func(w lockfile.Warning) {
			_, _ = fmt.Fprintln(r.errw, "warning:", w)
		})
		if err != nil {
			return err
		}
		if r.o.json {
			if err := r.printJSON(map[string]any{"feed": feed, "summary": map[string]int{
				"approved": sum["approved"], "pending": sum["pending"], "missing": sum["missing"]}, "entries": entries}); err != nil {
				return err
			}
		} else {
			tw := newTable(r.out)
			row(tw, "STATUS", "FORMAT", "PACKAGE", "VERSION", "DETAIL")
			for _, e := range entries {
				if e.Status != "approved" || r.o.all {
					row(tw, e.Status, e.Format, e.Package, e.Version, dash(e.Detail))
				}
			}
			_ = tw.Flush()
			_, _ = fmt.Fprintf(r.out, "feed %s: %d approved, %d pending, %d missing\n", feed, sum["approved"], sum["pending"], sum["missing"])
		}
		if sum["missing"] > 0 {
			return exitError{ExitFailure}
		}
		return nil
	},
}

// diffLockfile compares every entry of a lockfile (or Dockerfile, k8s manifest) with feed, sorted by format,
// package and version; sum counts entries per status.
func (r *runner) diffLockfile(ctx context.Context, path, feed string, warn func(lockfile.Warning)) ([]diffEntry, map[string]int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	items, warns, err := lockfile.Parse(path, f)
	if err != nil {
		return nil, nil, err
	}
	for _, w := range warns {
		warn(w)
	}
	if items, err = r.upstreamImages(ctx, items); err != nil {
		return nil, nil, err
	}
	type pkgKey struct{ format, name string }
	var keys []pkgKey
	byPkg := map[pkgKey][]lockfile.Item{}
	for _, it := range items {
		k := pkgKey{string(it.Format), it.Package}
		if _, ok := byPkg[k]; !ok {
			keys = append(keys, k)
		}
		byPkg[k] = append(byPkg[k], it)
	}
	if _, err := r.api(); err != nil {
		return nil, nil, err
	}
	now := r.env.Now()
	results := make([][]diffEntry, len(keys))
	err = parallel(ctx, len(keys), func(ctx context.Context, i int) error {
		k := keys[i]
		vs, err := r.listVersions(ctx, k.format, k.name, "", nil)
		if err != nil && !isNotFound(err) {
			return err
		}
		for _, it := range byPkg[k] {
			e := diffEntry{Format: k.format, Package: k.name, Version: it.Version}
			e.Status, e.Detail = classify(vs, it.Version, feed, now)
			results[i] = append(results[i], e)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	entries := []diffEntry{}
	sum := map[string]int{}
	for _, rs := range results {
		for _, e := range rs {
			entries = append(entries, e)
			sum[e.Status]++
		}
	}
	slices.SortFunc(entries, func(a, b diffEntry) int {
		return strings.Compare(a.Format+"\x00"+a.Package+"\x00"+a.Version, b.Format+"\x00"+b.Package+"\x00"+b.Version)
	})
	return entries, sum, nil
}

func classify(vs []version, want, feed string, now time.Time) (status, detail string) {
	i := slices.IndexFunc(vs, func(v version) bool { return v.Version == want || slices.Contains(v.Aliases, want) })
	if i < 0 {
		return "missing", "not in catalog"
	}
	v := vs[i]
	switch v.State {
	case "approved":
		if v.ExpiresAt != nil && !now.Before(*v.ExpiresAt) {
			return "missing", "expired"
		}
		if slices.ContainsFunc(v.Feeds, func(a feedApproval) bool { return a.Feed == feed && a.Active }) {
			return "approved", ""
		}
		return "missing", "approved, but not in feed " + feed
	case "discovered", "requested", "quarantined", "needs_review":
		return "pending", v.State
	}
	return "missing", v.State
}

type exportRow struct {
	Format     string     `json:"format"`
	Package    string     `json:"package"`
	Version    string     `json:"version"`
	Digest     string     `json:"digest"`
	Tags       []string   `json:"tags,omitempty"`
	ApprovedAt string     `json:"approved_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
}

var exportSpec = spec{
	name: "export", summary: "list approved versions of a feed with expiry", usage: "--feed prod [--format table|json|csv]",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.Var(&o.feeds, "feed", "feed to export (required)")
		fs.StringVar(&o.format, "format", "table", "output format: table, json or csv")
	},
	run: func(ctx context.Context, r *runner, pos []string) error {
		if len(pos) != 0 || len(r.o.feeds) != 1 {
			return usagef("expected exactly one --feed")
		}
		format := r.o.format
		if r.o.json {
			format = "json"
		}
		if !slices.Contains([]string{"table", "json", "csv"}, format) {
			return usagef("invalid --format %q", format)
		}
		feed := r.o.feeds[0]
		if _, err := r.api(); err != nil {
			return err
		}
		var pkgs []struct{ Format, Name string }
		cursor := ""
		for {
			q := url.Values{"limit": {"500"}}
			if cursor != "" {
				q.Set("cursor", cursor)
			}
			p, _, err := fetch[page[struct{ Format, Name string }]](ctx, r, "GET", "/packages", q, nil)
			if err != nil {
				return err
			}
			pkgs = append(pkgs, p.Items...)
			if cursor = p.NextCursor; cursor == "" {
				break
			}
		}
		perPkg := make([][]exportRow, len(pkgs))
		err := parallel(ctx, len(pkgs), func(ctx context.Context, i int) error {
			vs, err := r.listVersions(ctx, pkgs[i].Format, pkgs[i].Name, feed, []string{"approved"})
			if err != nil {
				return err
			}
			for _, v := range vs {
				j := slices.IndexFunc(v.Feeds, func(a feedApproval) bool { return a.Feed == feed && a.Active })
				if v.State != "approved" || j < 0 {
					continue
				}
				d := ""
				if v.Digest != nil {
					d = *v.Digest
				}
				perPkg[i] = append(perPkg[i], exportRow{v.Format, v.Package, v.Version, d, v.Aliases, v.Feeds[j].ApprovedAt, v.ExpiresAt})
			}
			return nil
		})
		if err != nil {
			return err
		}
		rows := []exportRow{}
		for _, rs := range perPkg {
			rows = append(rows, rs...)
		}
		slices.SortFunc(rows, func(a, b exportRow) int {
			return strings.Compare(a.Format+"\x00"+a.Package+"\x00"+a.Version, b.Format+"\x00"+b.Package+"\x00"+b.Version)
		})
		exp := func(t *time.Time) string {
			if t == nil {
				return ""
			}
			return t.UTC().Format(time.RFC3339)
		}
		switch format {
		case "json":
			return r.printJSON(rows)
		case "csv":
			w := csv.NewWriter(r.out)
			_ = w.Write([]string{"format", "package", "version", "digest", "approved_at", "expires_at"})
			for _, x := range rows {
				_ = w.Write([]string{x.Format, x.Package, x.Version, x.Digest, x.ApprovedAt, exp(x.ExpiresAt)})
			}
			w.Flush()
			return w.Error()
		}
		tw := newTable(r.out)
		row(tw, "FORMAT", "PACKAGE", "VERSION", "APPROVED", "EXPIRES")
		for _, x := range rows {
			row(tw, x.Format, x.Package, x.Version, x.ApprovedAt, dash(exp(x.ExpiresAt)))
		}
		return tw.Flush()
	},
}
