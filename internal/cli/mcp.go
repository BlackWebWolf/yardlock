package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/lockfile"
)

// yardlock mcp: a Model Context Protocol server on stdin/stdout (newline-delimited JSON-RPC 2.0) that lets AI coding
// agents check versions, compare lockfiles and file requests with the caller's token. It never approves, rejects,
// promotes or revokes: agents are requesters, and the four-eyes rule keeps a person in every decision.

var mcpProtocolVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

const mcpInstructions = `Yardlock decides which dependency versions builds may install. Clients (npm, terraform, docker, go) only see approved versions; anything else fails with "not found".
Before adding or upgrading a dependency, call check_version (search_packages finds names in any format: npm, terraform providers and modules, oci images, raw tools, go modules) (or list_approved_versions to pick a version that is already approved; check_lockfile for a whole lockfile).
If the version is not approved, call request_versions with a concrete reason (what it is for and why this version), then tell the user the request link: a person approves it.
Do not work around a refusal: no other registry, no vendoring or copying the package, no switching to an unapproved version.`

var mcpSpec = spec{
	name:    "mcp",
	summary: "serve the Model Context Protocol on stdin/stdout for AI coding agents (check, list, request)",
	usage:   "[--feed prod] [--read-only]",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.Var(&o.feeds, "feed", "default feed when a tool call names none (default $YARDLOCK_FEED)")
		fs.BoolVar(&o.readOnly, "read-only", false, "offer no tool that files requests")
	},
	run: runMCP,
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
	write       bool
	call        func(ctx context.Context, r *runner, args json.RawMessage) (any, error)
}

// toolError is a tool failure the agent should read (isError result), not a protocol error.
type toolError struct{ msg string }

func (e toolError) Error() string { return e.msg }

func runMCP(ctx context.Context, r *runner, pos []string) error {
	if len(pos) != 0 {
		return usagef("unexpected arguments")
	}
	if _, err := r.api(); err != nil {
		return err
	}
	tools := mcpTools(r.o.readOnly)
	in := r.env.Stdin
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	enc := json.NewEncoder(r.out)
	reply := func(id json.RawMessage, result any, rerr *rpcError) error {
		msg := map[string]any{"jsonrpc": "2.0", "id": id}
		if rerr != nil {
			msg["error"] = rerr
		} else {
			msg["result"] = result
		}
		return enc.Encode(msg)
	}
	for sc.Scan() {
		line := sc.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		var m rpcMessage
		if err := json.Unmarshal(line, &m); err != nil {
			if err := reply(json.RawMessage("null"), nil, &rpcError{-32700, "parse error"}); err != nil {
				return err
			}
			continue
		}
		if len(m.ID) == 0 || m.Method == "" {
			continue // notification (initialized, cancelled) or a response: nothing to answer
		}
		result, rerr := r.mcpDispatch(ctx, tools, m)
		if err := reply(m.ID, result, rerr); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func (r *runner) mcpDispatch(ctx context.Context, tools []mcpTool, m rpcMessage) (any, *rpcError) {
	switch m.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(m.Params, &p)
		v := mcpProtocolVersions[0]
		if slices.Contains(mcpProtocolVersions, p.ProtocolVersion) {
			v = p.ProtocolVersion
		}
		return map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "yardlock", "title": "Yardlock", "version": "1"},
			"instructions":    mcpInstructions,
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": tools}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(m.Params, &p); err != nil {
			return nil, &rpcError{-32602, "invalid params"}
		}
		i := slices.IndexFunc(tools, func(t mcpTool) bool { return t.Name == p.Name })
		if i < 0 {
			return nil, &rpcError{-32602, "unknown tool: " + p.Name}
		}
		if len(p.Arguments) == 0 {
			p.Arguments = json.RawMessage("{}")
		}
		out, err := tools[i].call(ctx, r, p.Arguments)
		if err != nil {
			return mcpText(r.redact(r.mcpErrorText(err)), nil, true), nil
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		return mcpText(string(b), out, false), nil
	}
	return nil, &rpcError{-32601, "method not found: " + m.Method}
}

func mcpText(text string, structured any, isErr bool) map[string]any {
	res := map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isErr}
	if structured != nil {
		res["structuredContent"] = structured
	}
	return res
}

func (r *runner) mcpErrorText(err error) string {
	var te toolError
	if errors.As(err, &te) {
		return te.msg
	}
	var ae *APIError
	if errors.As(err, &ae) {
		return fmt.Sprintf("Yardlock refused: %s (%s, HTTP %d)", ae.Message, ae.Code, ae.Status)
	}
	return "error: " + err.Error()
}

var mcpFormats = []any{"npm", "terraform", "oci", "raw", "go", "terraform-module", "helm"}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func objSchema(props map[string]any, required ...string) map[string]any {
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

var (
	propFormat  = map[string]any{"type": "string", "enum": mcpFormats, "description": "Package format: npm, terraform (providers), terraform-module (modules), oci (container images), raw (binaries) or go (modules)."}
	propName    = strProp("Package name: npm name (lodash, @scope/pkg), terraform provider (hashicorp/aws), terraform module (terraform-aws-modules/vpc/aws), image (docker.io/library/alpine), raw package path or Go module path (golang.org/x/text).")
	propVersion = strProp("Exact version; for oci a tag or sha256 digest.")
	propFeed    = strProp("Feed (environment), e.g. sandbox, staging or prod. Defaults to the server's --feed.")
)

func mcpTools(readOnly bool) []mcpTool {
	ro := map[string]any{"readOnlyHint": true, "openWorldHint": false}
	all := []mcpTool{
		{
			Name: "check_version", Title: "Check a dependency version",
			Description: "Whether one version may be installed from a feed: approved (installable now), pending (an open request holds it), requestable/unknown (needs a request), rejected/expired (may be requested again) or revoked (never). " +
				"The result has state, installable, decided (false only while pending) and next_action: install, wait_for_decision (get_request with request_id), request (file a request for it) or pick_another_version. Call before adding or upgrading a dependency.",
			InputSchema: objSchema(map[string]any{"format": propFormat, "name": propName, "version": propVersion, "feed": propFeed}, "format", "name", "version"),
			Annotations: ro, call: mcpCheckVersion,
		},
		{
			Name: "search_packages", Title: "Search packages known to Yardlock",
			Description: "Packages in the catalog of every format (npm, terraform providers and modules, oci images, raw tools, go modules), by name substring. " +
				"A package missing here can still be checked and requested (npm, terraform, oci, terraform-module and go are looked up upstream); " +
				"raw tools are the exception: only the configured ones listed here can be requested.",
			InputSchema: objSchema(map[string]any{
				"query":  strProp("Substring of the package name; empty lists everything."),
				"format": map[string]any{"type": "string", "enum": mcpFormats, "description": "Only this format."},
				"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "Most results (default 50)."},
			}),
			Annotations: ro, call: mcpSearchPackages,
		},
		{
			Name: "where_used", Title: "Show where a package is used",
			Description: "Which clients (GitLab CI projects, API token owners) pulled a package from which feed, by version, with first and last pull and a count. " +
				"Use it for incident questions such as \"which projects use lodash below 4.17.21\" before proposing an upgrade.",
			InputSchema: objSchema(map[string]any{
				"format":  propFormat,
				"name":    propName,
				"version": strProp("Only this exact version."),
				"range":   strProp("Only versions matching this semver constraint, e.g. <4.17.21."),
				"feed":    strProp("Only pulls from this feed; empty means every feed."),
				"since":   strProp("How far back: a duration such as 90d, 2w or 12h, or a date. Default 90d."),
			}, "format", "name"),
			Annotations: ro, call: mcpWhereUsed,
		},
		{
			Name: "list_approved_versions", Title: "List approved versions of a package",
			Description: "Versions of a package that are approved and installable in a feed now, with tags and expiry. Use it to pick a version that needs no request.",
			InputSchema: objSchema(map[string]any{"format": propFormat, "name": propName, "feed": propFeed}, "format", "name"),
			Annotations: ro, call: mcpListApproved,
		},
		{
			Name: "check_lockfile", Title: "Compare a lockfile with a feed",
			Description: "Every entry of a lockfile or manifest (package-lock.json, npm-shrinkwrap.json, .terraform.lock.hcl, go.sum, go.mod, Chart.lock, Dockerfile, Kubernetes YAML) classified as approved, pending or missing for a feed. Path is relative to the server's working directory.",
			InputSchema: objSchema(map[string]any{"path": strProp("Path of the lockfile or manifest."), "feed": propFeed}, "path"),
			Annotations: ro, call: mcpCheckLockfile,
		},
		{
			Name: "get_request", Title: "Show a request",
			Description: "Status of an approval request with the outcome of each item (approved, pending review, rejected and why).",
			InputSchema: objSchema(map[string]any{"id": map[string]any{"type": "integer", "description": "Request id."}}, "id"),
			Annotations: ro, call: mcpGetRequest,
		},
		{
			Name: "request_versions", Title: "Request approval of versions",
			Description: "Files one approval request for up to 500 versions. It is decided feed by feed along the promotion chain (e.g. sandbox, then staging, then prod) up to the target. Each version is fetched, pinned, checked and then approved by policy or by a person (never by the requester). Give a concrete reason; tell the user the returned link.",
			InputSchema: objSchema(map[string]any{
				"items": map[string]any{"type": "array", "minItems": 1, "maxItems": lockfile.MaxItems, "items": objSchema(
					map[string]any{"format": propFormat, "name": propName, "version": propVersion}, "format", "name", "version")},
				"feeds":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Feeds whose promotion chain the request follows. Defaults to the server's --feed."},
				"target": strProp("Last feed to reach, e.g. staging for a staging-only tool. Defaults to the end of the chain (normally prod)."),
				"reason": map[string]any{"type": "string", "minLength": 10, "description": "Why these versions are needed: what for, and why this version."},
			}, "items", "reason"),
			Annotations: map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false},
			write:       true, call: mcpRequestVersions,
		},
	}
	if readOnly {
		all = slices.DeleteFunc(all, func(t mcpTool) bool { return t.write })
	}
	return all
}

func decodeArgs(raw json.RawMessage, v any) error {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return toolError{"invalid arguments: " + err.Error()}
	}
	return nil
}

func (r *runner) mcpFeed(feed string) (string, error) {
	switch {
	case feed != "":
		return feed, nil
	case len(r.o.feeds) > 0:
		return r.o.feeds[0], nil
	case r.env.Getenv("YARDLOCK_FEED") != "":
		return r.env.Getenv("YARDLOCK_FEED"), nil
	}
	return "", toolError{"no feed: pass feed, or start the server with --feed or YARDLOCK_FEED"}
}

func checkFormat(f string) error {
	if !core.Format(f).Valid() {
		return toolError{fmt.Sprintf("unknown format %q (npm, terraform, terraform-module, oci, raw, go, helm)", f)}
	}
	return nil
}

// requestFormURL is the web form for requesting one version, the same link clients get with a refusal.
func (r *runner) requestFormURL(format, name, version, feed string) string {
	q := url.Values{"feed": {feed}, "format": {format}, "package": {name}, "version": {version}}
	return strings.TrimRight(r.o.url, "/") + "/requests/new?" + q.Encode()
}

type preflight struct {
	Known    bool `json:"known"`
	Resolved *struct {
		ID        int64   `json:"id"`
		Version   string  `json:"version"`
		Digest    *string `json:"digest"`
		State     string  `json:"state"`
		ExpiresAt *string `json:"expires_at"`
	} `json:"resolved"`
	Revocation *struct {
		RevokedAt string `json:"revoked_at"`
		Reason    string `json:"reason"`
	} `json:"revocation"`
	Feeds      []preflightFeed `json:"feeds"`
	CanRequest bool            `json:"can_request"`
}

type preflightFeed struct {
	Feed              string `json:"feed"`
	State             string `json:"state"`
	RequestID         *int64 `json:"request_id"`
	PendingRevocation *struct {
		Deadline time.Time `json:"deadline"`
		Findings []string  `json:"findings"`
	} `json:"pending_revocation,omitempty"`
	AcceptedFindings []string `json:"accepted_findings,omitempty"`
}

func mcpCheckVersion(ctx context.Context, r *runner, raw json.RawMessage) (any, error) {
	var a struct{ Format, Name, Version, Feed string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := checkFormat(a.Format); err != nil {
		return nil, err
	}
	feed, err := r.mcpFeed(a.Feed)
	if err != nil {
		return nil, err
	}
	q := url.Values{"version": {a.Version}, "feed": {feed}}
	p, _, err := fetch[preflight](ctx, r, "GET", "/packages/"+a.Format+"/"+url.PathEscape(a.Name)+"/versions/resolve", q, nil)
	state := "unknown"
	var reqID *int64
	switch {
	case isNotFound(err):
	case err != nil:
		return nil, err
	default:
		for _, f := range p.Feeds {
			if f.Feed == feed {
				state, reqID = f.State, f.RequestID
			}
		}
	}
	out := map[string]any{"format": a.Format, "name": a.Name, "version": a.Version, "feed": feed, "state": state,
		"installable": state == "approved", "decided": state != "pending", "next_action": checkNextAction(state, err == nil && !p.CanRequest)}
	switch state {
	case "approved":
		out["summary"] = "Approved: installable from feed " + feed + " now."
	case "pending":
		out["summary"] = "Not installable yet: an open request holds it; a person or the policy still has to decide."
		if reqID != nil {
			out["request_id"], out["request_url"] = *reqID, r.link(*reqID)
		}
	case "revoked":
		out["summary"] = "Revoked: it can never be installed or requested again. Pick another version."
		if p.Revocation != nil {
			out["revocation_reason"] = p.Revocation.Reason
		}
	default:
		out["summary"] = "Not approved in feed " + feed + ". Call request_versions with a concrete reason, or pick an approved version (list_approved_versions)."
		out["request_form_url"] = r.requestFormURL(a.Format, a.Name, a.Version, feed)
	}
	if p.Resolved != nil && p.Resolved.Digest != nil {
		out["digest"] = *p.Resolved.Digest
	}
	return out, nil
}

// checkNextAction is what the agent should do next: install, wait_for_decision, request or pick_another_version.
func checkNextAction(state string, cannotRequest bool) string {
	switch {
	case state == "approved":
		return "install"
	case state == "pending":
		return "wait_for_decision"
	case state == "revoked" || cannotRequest:
		return "pick_another_version"
	}
	return "request"
}

func mcpSearchPackages(ctx context.Context, r *runner, raw json.RawMessage) (any, error) {
	var a struct {
		Query, Format string
		Limit         int
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Format != "" {
		if err := checkFormat(a.Format); err != nil {
			return nil, err
		}
	}
	if a.Limit <= 0 || a.Limit > 200 {
		a.Limit = 50
	}
	q := url.Values{"limit": {strconv.Itoa(a.Limit)}}
	if a.Query != "" {
		q.Set("q", a.Query)
	}
	if a.Format != "" {
		q.Set("format", a.Format)
	}
	pg, _, err := fetch[page[pkgItem]](ctx, r, "GET", "/packages", q, nil)
	if err != nil {
		return nil, err
	}
	items := make([]map[string]any, 0, len(pg.Items))
	for _, p := range pg.Items {
		items = append(items, map[string]any{"format": p.Format, "name": p.Name, "upstream": p.Upstream})
	}
	out := map[string]any{"packages": items}
	if pg.NextCursor != "" {
		out["more"] = "More packages match; narrow the query or the format."
	}
	return out, nil
}

func mcpWhereUsed(ctx context.Context, r *runner, raw json.RawMessage) (any, error) {
	var a struct{ Format, Name, Version, Range, Feed, Since string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := checkFormat(a.Format); err != nil {
		return nil, err
	}
	if a.Version != "" && a.Range != "" {
		return nil, toolError{"give version or range, not both"}
	}
	q := url.Values{}
	for k, v := range map[string]string{"version": a.Version, "range": a.Range, "feed": a.Feed, "since": a.Since} {
		if v != "" {
			q.Set(k, v)
		}
	}
	rep, _, err := fetch[usageReport](ctx, r, "GET", "/packages/"+a.Format+"/"+url.PathEscape(a.Name)+"/usage", q, nil)
	if isNotFound(err) {
		return nil, toolError{fmt.Sprintf("%s %s is not in the catalog (or that version is unknown): nothing has pulled it through Yardlock.", a.Format, a.Name)}
	}
	if err != nil {
		return nil, err
	}
	items := make([]map[string]any, 0, len(rep.Items))
	for _, u := range rep.Items {
		client := "anonymous"
		if u.ClientName != nil {
			client = *u.ClientName
		}
		items = append(items, map[string]any{"version": u.Version, "feed": u.Feed, "client": client, "pulls": u.Pulls,
			"first_pulled_at": u.FirstPulledAt.UTC().Format(time.RFC3339), "last_pulled_at": u.LastPulledAt.UTC().Format(time.RFC3339)})
	}
	return map[string]any{"since": rep.Since.UTC().Format(time.RFC3339), "clients": rep.Clients, "usage": items}, nil
}

type pkgItem struct {
	Format   string `json:"format"`
	Name     string `json:"name"`
	Upstream string `json:"upstream"`
}

func mcpListApproved(ctx context.Context, r *runner, raw json.RawMessage) (any, error) {
	var a struct{ Format, Name, Feed string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := checkFormat(a.Format); err != nil {
		return nil, err
	}
	feed, err := r.mcpFeed(a.Feed)
	if err != nil {
		return nil, err
	}
	vs, err := r.listVersions(ctx, a.Format, a.Name, feed, []string{"approved"})
	if err != nil && !isNotFound(err) {
		return nil, err
	}
	now := r.env.Now()
	type av struct {
		Version   string   `json:"version"`
		Tags      []string `json:"tags,omitempty"`
		ExpiresAt string   `json:"expires_at,omitempty"`
	}
	list := []av{}
	for _, v := range vs {
		if st, _ := classify([]version{v}, v.Version, feed, now); st != "approved" {
			continue
		}
		x := av{Version: v.Version, Tags: v.Aliases}
		if v.ExpiresAt != nil {
			x.ExpiresAt = v.ExpiresAt.UTC().Format("2006-01-02")
		}
		list = append(list, x)
	}
	return map[string]any{"format": a.Format, "name": a.Name, "feed": feed, "approved_versions": list}, nil
}

func mcpCheckLockfile(ctx context.Context, r *runner, raw json.RawMessage) (any, error) {
	var a struct{ Path, Feed string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	feed, err := r.mcpFeed(a.Feed)
	if err != nil {
		return nil, err
	}
	var warnings []string
	entries, sum, err := r.diffLockfile(ctx, a.Path, feed, func(w lockfile.Warning) { warnings = append(warnings, fmt.Sprint(w)) })
	if err != nil {
		var ae *APIError
		if !errors.As(err, &ae) {
			return nil, toolError{"cannot read " + a.Path + ": " + err.Error()}
		}
		return nil, err
	}
	out := map[string]any{"feed": feed, "summary": map[string]int{
		"approved": sum["approved"], "pending": sum["pending"], "missing": sum["missing"]}, "entries": entries}
	if len(warnings) > 0 {
		out["warnings"] = warnings
	}
	return out, nil
}

func mcpGetRequest(ctx context.Context, r *runner, raw json.RawMessage) (any, error) {
	var a struct {
		ID int64 `json:"id"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	rq, _, err := fetch[request](ctx, r, "GET", "/requests/"+strconv.FormatInt(a.ID, 10), nil, nil)
	if err != nil {
		return nil, err
	}
	return r.mcpRequestView(rq), nil
}

func (r *runner) mcpRequestView(rq request) map[string]any {
	type itemView struct {
		Format  string   `json:"format"`
		Name    string   `json:"name"`
		Version string   `json:"version"`
		Status  string   `json:"status"`
		Outcome string   `json:"outcome,omitempty"`
		Reasons []string `json:"reasons,omitempty"`
	}
	items := []itemView{}
	for _, it := range rq.Items {
		v := itemView{Format: it.Version.Format, Name: it.Version.Package, Version: it.Version.Version, Status: it.Status}
		if it.Outcome != nil {
			v.Outcome, v.Reasons = it.Outcome.Kind, it.Outcome.Reasons
		}
		items = append(items, v)
	}
	out := map[string]any{"id": rq.ID, "status": rq.outcome(), "feeds": rq.Feeds, "reason": rq.Reason,
		"url": r.link(rq.ID), "items": items}
	if rq.Target != nil {
		out["target"] = *rq.Target
	}
	return out
}

func mcpRequestVersions(ctx context.Context, r *runner, raw json.RawMessage) (any, error) {
	var a struct {
		Items []struct {
			Format, Name, Version string
		} `json:"items"`
		Feeds  []string `json:"feeds"`
		Target string   `json:"target"`
		Reason string   `json:"reason"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(a.Reason)) < 10 {
		return nil, toolError{"reason is required: say what the versions are for and why these versions"}
	}
	if len(a.Items) == 0 || len(a.Items) > lockfile.MaxItems {
		return nil, toolError{fmt.Sprintf("items: 1 to %d entries", lockfile.MaxItems)}
	}
	feeds := a.Feeds
	if len(feeds) == 0 && a.Target != "" {
		feeds = []string{a.Target}
	}
	if len(feeds) == 0 {
		f, err := r.mcpFeed("")
		if err != nil {
			return nil, err
		}
		feeds = []string{f}
	}
	items := make([]lockfile.Item, 0, len(a.Items))
	for _, it := range a.Items {
		if err := checkFormat(it.Format); err != nil {
			return nil, err
		}
		items = append(items, lockfile.Item{Format: core.Format(it.Format), Package: it.Name, Version: it.Version})
	}
	body, err := lockfile.ToCreateRequest(items, feeds, a.Reason)
	if err != nil {
		return nil, toolError{err.Error()}
	}
	body.Target = a.Target
	rq, _, err := fetch[request](ctx, r, "POST", "/requests", nil, body)
	if isNotFound(err) {
		return nil, toolError{"Yardlock refused: a package or version does not exist upstream (check the name and the exact version; " +
			"for oci use a tag or digest that exists; raw tools must be configured: search_packages with format raw lists them). Nothing was requested."}
	}
	if err != nil {
		return nil, err
	}
	out := r.mcpRequestView(rq)
	out["next"] = "Tell the user the request link. The versions are fetched and checked now; the policy or a person decides. Check progress with get_request."
	return out, nil
}
