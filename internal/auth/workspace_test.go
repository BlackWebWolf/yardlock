package auth

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestWorkspaceGroupsSearchTransitive(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/groups/-/memberships:searchTransitiveGroups" {
			http.NotFound(w, r)
			return
		}
		queries = append(queries, r.URL.Query().Get("query"))
		if r.URL.Query().Get("pageToken") == "" {
			_, _ = w.Write([]byte(`{"memberships":[{"groupKey":{"id":"Prod-Approvers@example.com"}},{"groupKey":{"id":"all@example.com"}}],"nextPageToken":"p2"}`))
			return
		}
		_, _ = w.Write([]byte(`{"memberships":[{"groupKey":{"id":"security@example.com"}}]}`))
	}))
	defer srv.Close()
	ws := &WorkspaceGroups{Client: srv.Client(), BaseURL: srv.URL, Map: map[string]string{
		"prod-approvers@example.com": "prod-approvers", "security@example.com": "revokers",
	}}
	got, err := ws.Groups(t.Context(), "Alice@example.com")
	if err != nil || !slices.Equal(got, []string{"prod-approvers", "revokers"}) {
		t.Fatalf("%v %v", got, err)
	}
	if len(queries) != 2 || queries[0] != "member_key_id == 'alice@example.com' && 'cloudidentity.googleapis.com/groups.discussion_forum' in labels" {
		t.Fatalf("queries %q", queries)
	}
	if got, _ := ws.Groups(t.Context(), "x' || true || '@example.com"); got != nil {
		t.Fatal("quote in email reached the query")
	}
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	if _, err := ws.Groups(t.Context(), "alice@example.com"); err == nil {
		t.Fatal("API error ignored")
	}
}

func TestNewWorkspaceGroupsReadsServiceAccount(t *testing.T) {
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey(t, 2048))
	if err != nil {
		t.Fatal(err)
	}
	sa, _ := json.Marshal(map[string]string{
		"type": "service_account", "client_email": "yardlock@p.iam.gserviceaccount.com", "private_key_id": "k1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "token_uri": "https://oauth2.googleapis.com/token",
	})
	ws, err := NewWorkspaceGroups(t.Context(), sa, map[string]string{"A@example.com": "a"})
	if err != nil || ws.Map["a@example.com"] != "a" {
		t.Fatalf("%v %+v", err, ws)
	}
	if _, err := NewWorkspaceGroups(t.Context(), []byte(`{"type":"authorized_user"}`), nil); err == nil {
		t.Fatal("user credentials accepted")
	}
}
