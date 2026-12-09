package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const (
	cloudIdentityURL   = "https://cloudidentity.googleapis.com"
	cloudIdentityScope = "https://www.googleapis.com/auth/cloud-identity.groups.readonly"
	workspaceMaxPages  = 20
)

// WorkspaceGroups resolves groups through the Cloud Identity groups API (memberships:searchTransitiveGroups),
// so nested groups count. Only Google groups listed in Map grant anything.
type WorkspaceGroups struct {
	// Client must add Google credentials with the read-only groups scope; see NewWorkspaceGroups.
	Client  *http.Client
	BaseURL string
	// Map is Google group email -> Yardlock group.
	Map map[string]string
}

var _ GroupResolver = (*WorkspaceGroups)(nil)

// NewWorkspaceGroups reads service-account or workload-identity-federation credentials (JSON) and asks
// only for the read-only Cloud Identity groups scope.
func NewWorkspaceGroups(ctx context.Context, credentialsJSON []byte, groups map[string]string) (*WorkspaceGroups, error) {
	creds, err := google.CredentialsFromJSONWithType(ctx, credentialsJSON, credentialsType(credentialsJSON), cloudIdentityScope)
	if err != nil {
		return nil, fmt.Errorf("auth: google workspace credentials: %w", err)
	}
	base := &http.Client{Timeout: 10 * time.Second}
	client := oauth2.NewClient(context.WithValue(ctx, oauth2.HTTPClient, base), creds.TokenSource)
	client.Timeout = 10 * time.Second
	m := map[string]string{}
	for k, v := range groups {
		m[strings.ToLower(k)] = v
	}
	return &WorkspaceGroups{Client: client, BaseURL: cloudIdentityURL, Map: m}, nil
}

func credentialsType(b []byte) google.CredentialsType {
	var v struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(b, &v)
	if v.Type == string(google.ExternalAccount) {
		return google.ExternalAccount
	}
	return google.ServiceAccount
}

type transitiveGroups struct {
	Memberships []struct {
		GroupKey struct {
			ID string `json:"id"`
		} `json:"groupKey"`
	} `json:"memberships"`
	NextPageToken string `json:"nextPageToken"`
}

func (w *WorkspaceGroups) Groups(ctx context.Context, email string) ([]string, error) {
	if email == "" || strings.ContainsAny(email, `'"\ `) {
		return nil, nil
	}
	q := fmt.Sprintf("member_key_id == '%s' && 'cloudidentity.googleapis.com/groups.discussion_forum' in labels", strings.ToLower(email))
	var out []string
	token := ""
	for range workspaceMaxPages {
		v := url.Values{"query": {q}}
		if token != "" {
			v.Set("pageToken", token)
		}
		page, err := w.page(ctx, strings.TrimRight(w.BaseURL, "/")+"/v1/groups/-/memberships:searchTransitiveGroups?"+v.Encode())
		if err != nil {
			return nil, err
		}
		for _, m := range page.Memberships {
			if g, ok := w.Map[strings.ToLower(m.GroupKey.ID)]; ok {
				out = union(out, []string{g})
			}
		}
		if token = page.NextPageToken; token == "" {
			return out, nil
		}
	}
	return nil, errors.New("auth: google workspace: too many pages")
}

func (w *WorkspaceGroups) page(ctx context.Context, u string) (transitiveGroups, error) {
	var page transitiveGroups
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return page, err
	}
	res, err := w.Client.Do(req)
	if err != nil {
		return page, fmt.Errorf("auth: google workspace: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return page, fmt.Errorf("auth: google workspace: status %d", res.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&page); err != nil {
		return page, fmt.Errorf("auth: google workspace: %w", err)
	}
	return page, nil
}
