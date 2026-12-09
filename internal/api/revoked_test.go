package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func revokedFixture(t *testing.T) (*fixture, string) {
	f := newFixture(t)
	node := core.PackageRef{Format: core.FormatOCI, Name: "docker.io/library/node"}
	digest := "sha256:" + strings.Repeat("a", 64)
	f.cat.versions[50] = &core.Version{ID: 50, PackageID: 9, Ref: node, Name: digest, State: core.StateRevoked, StateChangedAt: t0}
	f.cat.aliases = map[core.ID][]string{50: {"14"}}
	f.cat.decisions = append(f.cat.decisions, core.Decision{VersionID: 50, Kind: core.DecisionRevoke, Decider: core.Principal{Subject: "oidc:sec"},
		Reason: "Advisory GHSA-xxxx", DecidedAt: t0})
	return f, digest
}

type refusal struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Refused []struct {
		Index   int    `json:"index"`
		Version string `json:"version"`
		Message string `json:"message"`
	} `json:"refused_items"`
}

func TestRequestRevokedVersionRefused(t *testing.T) {
	f, digest := revokedFixture(t)
	oci := func(v string) map[string]string {
		return map[string]string{"format": "oci", "package": "docker.io/library/node", "version": v}
	}
	for name, v := range map[string]string{"digest": digest, "tag": "14"} {
		res := f.env.do(asUser(alice), "POST", "/requests", map[string]any{"items": []any{oci(v)}, "feeds": []string{"prod"}, "reason": "x"})
		if res.status != http.StatusConflict {
			t.Fatalf("%s: %d %s", name, res.status, res.body)
		}
		var out refusal
		res.json(t, &out)
		for _, want := range []string{"docker.io/library/node", "2026-12-08 10:00 UTC", "oidc:sec", "Advisory GHSA-xxxx"} {
			if out.Code != "version_revoked" || !strings.Contains(out.Message, want) {
				t.Errorf("%s: missing %q in %s", name, want, res.body)
			}
		}
		if len(out.Refused) != 1 || out.Refused[0].Index != 0 || out.Refused[0].Version != v {
			t.Errorf("%s: refused_items %s", name, res.body)
		}
	}
	if len(f.cat.requests) != 0 {
		t.Fatalf("requests created: %d", len(f.cat.requests))
	}
}

func TestRequestBatchWithRevokedRefusedWhole(t *testing.T) {
	f, _ := revokedFixture(t)
	f.cat.addVersion("1.0.0", core.StateNeedsReview)
	items := []any{ref("1.0.0"), map[string]string{"format": "oci", "package": "docker.io/library/node", "version": "14"}}
	res := f.env.do(asUser(alice), "POST", "/requests", map[string]any{"items": items, "feeds": []string{"prod"}, "reason": "x"})
	if res.status != http.StatusConflict {
		t.Fatalf("%d %s", res.status, res.body)
	}
	var out refusal
	res.json(t, &out)
	if len(out.Refused) != 1 || out.Refused[0].Index != 1 || len(f.cat.requests) != 0 {
		t.Fatalf("refused %s, requests %d", res.body, len(f.cat.requests))
	}
}
