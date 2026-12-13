package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// mcpSession sends lines to `yardlock mcp args...` as user and returns the responses by id.
func (h *harness) mcpSession(user string, args []string, lines ...string) map[int]map[string]any {
	h.t.Helper()
	env := h.env(h.tokens[user])
	env.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	var out, errw bytes.Buffer
	var cmd Command
	for _, c := range env.Commands() {
		if c.Name == "mcp" {
			cmd = c
		}
	}
	if code := cmd.Run(context.Background(), args, &out, &errw); code != 0 {
		h.t.Fatalf("mcp exit %d: %s", code, errw.String())
	}
	res := map[int]map[string]any{}
	for line := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			h.t.Fatalf("not JSON: %q", line)
		}
		id, _ := m["id"].(float64)
		res[int(id)] = m
	}
	return res
}

func call(id int, tool string, args any) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args}})
	return string(b)
}

// toolResult returns the structured content and isError of a tools/call response.
func toolResult(t *testing.T, m map[string]any) (map[string]any, bool) {
	t.Helper()
	r, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", m)
	}
	sc, _ := r["structuredContent"].(map[string]any)
	if sc == nil {
		content := r["content"].([]any)
		sc = map[string]any{"text": content[0].(map[string]any)["text"]}
	}
	return sc, r["isError"] == true
}

func TestMCPHandshakeAndTools(t *testing.T) {
	h := newHarness(t)
	res := h.mcpSession("alice", nil,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/list"}`,
		`not json`,
	)
	init := res[1]["result"].(map[string]any)
	if init["protocolVersion"] != "2025-03-26" || !strings.Contains(init["instructions"].(string), "request_versions") {
		t.Fatalf("initialize: %v", init)
	}
	var names []string
	for _, x := range res[2]["result"].(map[string]any)["tools"].([]any) {
		names = append(names, x.(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "check_version,search_packages,where_used,list_approved_versions,check_lockfile,get_request,request_versions" {
		t.Fatalf("tools: %v", names)
	}
	for _, n := range names {
		if strings.Contains(n, "approve") && n != "list_approved_versions" || strings.Contains(n, "revoke") || strings.Contains(n, "promote") {
			t.Fatalf("decision tool exposed: %s", n)
		}
	}
	if _, ok := res[3]["result"]; !ok {
		t.Fatalf("ping: %v", res[3])
	}
	if e := res[4]["error"].(map[string]any); e["code"].(float64) != -32601 {
		t.Fatalf("unknown method: %v", e)
	}
	if e := res[0]["error"].(map[string]any); e["code"].(float64) != -32700 {
		t.Fatalf("parse error: %v", res[0])
	}

	ro := h.mcpSession("alice", []string{"--read-only"}, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if strings.Contains(mustJSON(ro[1]), "request_versions") {
		t.Fatal("--read-only still offers request_versions")
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestMCPCheckListRequest(t *testing.T) {
	h := newHarness(t)
	id := h.cat.add(core.FormatNPM, "lodash", "4.17.21", core.StateApproved)
	h.cat.approvals[id] = []core.FeedApproval{{FeedID: 3, FeedName: "prod", VersionID: id, ApprovedAt: t0}}
	h.cat.add(core.FormatNPM, "lodash", "4.17.22", core.StateNeedsReview)

	res := h.mcpSession("alice", []string{"--feed", "prod"},
		call(1, "check_version", map[string]any{"format": "npm", "name": "lodash", "version": "4.17.21"}),
		call(2, "check_version", map[string]any{"format": "npm", "name": "lodash", "version": "5.0.0"}),
		call(3, "check_version", map[string]any{"format": "npm", "name": "never-seen", "version": "1.0.0", "feed": "staging"}),
		call(4, "list_approved_versions", map[string]any{"format": "npm", "name": "lodash"}),
		call(5, "check_version", map[string]any{"format": "pypi", "name": "x", "version": "1"}),
		call(6, "request_versions", map[string]any{"items": []any{map[string]any{"format": "npm", "name": "lodash", "version": "4.17.22"}}, "reason": "short"}),
		call(7, "request_versions", map[string]any{"items": []any{map[string]any{"format": "npm", "name": "lodash", "version": "4.17.22"}},
			"reason": "string helpers for the billing export"}),
		call(8, "check_version", map[string]any{"format": "npm", "name": "lodash", "version": "4.17.21", "unexpected": 1}),
	)
	if sc, isErr := toolResult(t, res[1]); isErr || sc["state"] != "approved" || sc["installable"] != true {
		t.Fatalf("approved: %v", sc)
	}
	sc, _ := toolResult(t, res[2])
	if sc["installable"] != false || !strings.Contains(sc["request_form_url"].(string), "/requests/new?") {
		t.Fatalf("unknown version: %v", sc)
	}
	if sc, isErr := toolResult(t, res[3]); isErr || sc["state"] != "unknown" || sc["feed"] != "staging" {
		t.Fatalf("unknown package: %v %v", sc, isErr)
	}
	sc, _ = toolResult(t, res[4])
	if vs := sc["approved_versions"].([]any); len(vs) != 1 || vs[0].(map[string]any)["version"] != "4.17.21" {
		t.Fatalf("approved list: %v", sc)
	}
	if _, isErr := toolResult(t, res[5]); !isErr {
		t.Fatal("unknown format accepted")
	}
	if _, isErr := toolResult(t, res[6]); !isErr {
		t.Fatal("short reason accepted")
	}
	sc, isErr := toolResult(t, res[7])
	if isErr || !strings.Contains(sc["url"].(string), "/requests/") || sc["feeds"].([]any)[0] != "sandbox" || sc["target"] != "prod" {
		t.Fatalf("request: %v %v", sc, isErr)
	}
	if _, isErr := toolResult(t, res[8]); !isErr {
		t.Fatal("unknown argument accepted")
	}

	rid := int(sc["id"].(float64))
	res = h.mcpSession("alice", nil, call(1, "get_request", map[string]any{"id": rid}))
	if sc, isErr := toolResult(t, res[1]); isErr || len(sc["items"].([]any)) != 1 {
		t.Fatalf("get_request: %v", sc)
	}
}

func TestMCPCheckLockfileAndFeedRequired(t *testing.T) {
	h := newHarness(t)
	id := h.cat.add(core.FormatNPM, "left-pad", "1.3.0", core.StateApproved)
	h.cat.approvals[id] = []core.FeedApproval{{FeedID: 3, FeedName: "prod", VersionID: id, ApprovedAt: t0}}
	lock := filepath.Join(t.TempDir(), "package-lock.json")
	if err := os.WriteFile(lock, []byte(`{"lockfileVersion":3,"packages":{"":{"name":"x"},
		"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},
		"node_modules/ghost":{"version":"0.0.1","resolved":"https://registry.npmjs.org/ghost/-/ghost-0.0.1.tgz"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res := h.mcpSession("alice", nil,
		call(1, "check_lockfile", map[string]any{"path": lock, "feed": "prod"}),
		call(2, "check_version", map[string]any{"format": "npm", "name": "left-pad", "version": "1.3.0"}),
		call(3, "check_lockfile", map[string]any{"path": filepath.Join(t.TempDir(), "missing.json"), "feed": "prod"}),
	)
	sc, isErr := toolResult(t, res[1])
	sum := sc["summary"].(map[string]any)
	if isErr || sum["approved"].(float64) != 1 || sum["missing"].(float64) != 1 {
		t.Fatalf("lockfile: %v", sc)
	}
	if sc, isErr := toolResult(t, res[2]); !isErr || !strings.Contains(sc["text"].(string), "no feed") {
		t.Fatalf("feed required: %v", sc)
	}
	if _, isErr := toolResult(t, res[3]); !isErr {
		t.Fatal("missing lockfile not reported")
	}
}

func TestMCPNeedsToken(t *testing.T) {
	env := Env{Getenv: func(string) string { return "" }, Stdin: strings.NewReader("")}
	for _, c := range env.Commands() {
		if c.Name == "mcp" {
			var out, errw bytes.Buffer
			if code := c.Run(context.Background(), nil, &out, &errw); code != ExitUsage || !strings.Contains(errw.String(), "YARDLOCK_URL") {
				t.Fatalf("exit %d: %s", code, errw.String())
			}
			return
		}
	}
	t.Fatal("no mcp command")
}

func TestMCPAllFormats(t *testing.T) {
	h := newHarness(t)
	for _, p := range []struct {
		f    core.Format
		name string
	}{{core.FormatNPM, "lodash"}, {core.FormatTerraform, "hashicorp/aws"}, {core.FormatOCI, "docker.io/library/alpine"}, {core.FormatRaw, "kubernetes/kubectl"}} {
		id := h.cat.add(p.f, p.name, "1.0.0", core.StateApproved)
		h.cat.approvals[id] = []core.FeedApproval{{FeedID: 3, FeedName: "prod", VersionID: id, ApprovedAt: t0}}
	}
	res := h.mcpSession("alice", []string{"--feed", "prod"},
		call(1, "search_packages", map[string]any{}),
		call(2, "search_packages", map[string]any{"query": "kube", "format": "raw"}),
		call(3, "search_packages", map[string]any{"format": "pypi"}),
		call(4, "check_version", map[string]any{"format": "terraform", "name": "hashicorp/aws", "version": "1.0.0"}),
		call(5, "check_version", map[string]any{"format": "oci", "name": "docker.io/library/alpine", "version": "1.0.0"}),
		call(6, "check_version", map[string]any{"format": "raw", "name": "kubernetes/kubectl", "version": "1.0.0"}),
		call(7, "list_approved_versions", map[string]any{"format": "raw", "name": "kubernetes/kubectl"}),
		call(8, "request_versions", map[string]any{"items": []any{
			map[string]any{"format": "terraform", "name": "hashicorp/aws", "version": "1.0.0"},
			map[string]any{"format": "raw", "name": "kubernetes/kubectl", "version": "1.0.0"},
		}, "reason": "provider and kubectl for the deploy pipeline", "feeds": []any{"staging"}}),
	)
	sc, _ := toolResult(t, res[1])
	if n := len(sc["packages"].([]any)); n != 4 {
		t.Fatalf("all formats: %v", sc)
	}
	sc, _ = toolResult(t, res[2])
	if ps := sc["packages"].([]any); len(ps) != 1 || ps[0].(map[string]any)["name"] != "kubernetes/kubectl" {
		t.Fatalf("raw search: %v", sc)
	}
	if _, isErr := toolResult(t, res[3]); !isErr {
		t.Fatal("unknown format accepted")
	}
	for _, id := range []int{4, 5, 6} {
		if sc, isErr := toolResult(t, res[id]); isErr || sc["installable"] != true {
			t.Fatalf("check %d: %v", id, sc)
		}
	}
	sc, _ = toolResult(t, res[7])
	if len(sc["approved_versions"].([]any)) != 1 {
		t.Fatalf("raw approved: %v", sc)
	}
	if sc, isErr := toolResult(t, res[8]); isErr || len(sc["items"].([]any)) != 2 {
		t.Fatalf("mixed request: %v %v", sc, isErr)
	}
}

func TestMCPWhereUsed(t *testing.T) {
	h := newHarness(t)
	id := h.cat.add(core.FormatNPM, "lodash", "4.17.20", core.StateApproved)
	h.cat.reports.usage = []catalog.UsageRow{
		{VersionID: id, Version: "4.17.20", Feed: "prod", Client: "gitlab:project/1", ClientDisplay: "acme/api", FirstAt: t0, LastAt: t0, Pulls: 3},
		{VersionID: id, Version: "4.17.20", Feed: "prod", FirstAt: t0, LastAt: t0, Pulls: 1},
	}
	res := h.mcpSession("alice", []string{"--read-only"},
		call(1, "where_used", map[string]any{"format": "npm", "name": "lodash", "range": "<4.17.21", "since": "30d"}),
		call(2, "where_used", map[string]any{"format": "npm", "name": "nope"}),
		call(3, "where_used", map[string]any{"format": "npm", "name": "lodash", "version": "1", "range": "<2"}),
	)
	sc, isErr := toolResult(t, res[1])
	us, _ := sc["usage"].([]any)
	if isErr || len(us) != 2 || us[0].(map[string]any)["client"] != "acme/api" || us[1].(map[string]any)["client"] != "anonymous" {
		t.Fatalf("where_used: %v", sc)
	}
	if !h.cat.reports.lastUsage.Since.Equal(t0.Add(-30 * 24 * time.Hour)) {
		t.Fatalf("since not passed: %+v", h.cat.reports.lastUsage)
	}
	for _, i := range []int{2, 3} {
		if _, isErr := toolResult(t, res[i]); !isErr {
			t.Fatalf("call %d should fail: %v", i, res[i])
		}
	}
}
