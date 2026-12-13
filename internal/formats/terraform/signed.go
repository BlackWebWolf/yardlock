package terraform

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// SignedArchiveTTL is how long a signed archive URL from <version>.json stays valid.
const SignedArchiveTTL = 10 * time.Minute

// MountPublic registers the signed archive route outside authentication; the URL itself is the credential.
func (a *Adapter) MountPublic(r core.Router) {
	r.Handle("/{feed}/terraform/providers/{hostname}/{namespace}/{type}/signed/{token}/{filename}", http.HandlerFunc(a.signedArchive))
}

func (a *Adapter) archiveMAC(feed string, versionID core.ID, d core.Digest, exp int64) string {
	m := hmac.New(sha256.New, a.cfg.URLKey)
	_, _ = fmt.Fprintf(m, "terraform-provider-archive\x00%s\x00%d\x00%s\x00%d", feed, versionID, d, exp)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (a *Adapter) signedArchiveURL(t target, v core.Version, f core.VersionFile) string {
	exp := a.deps.Now().Add(SignedArchiveTTL).Unix()
	token := fmt.Sprintf("%d.%d.%s", v.ID, exp, a.archiveMAC(t.feed, v.ID, f.Digest, exp))
	return fmt.Sprintf("%s/%s/terraform/providers/%s/%s/signed/%s/%s", strings.TrimRight(a.cfg.BaseURL, "/"),
		url.PathEscape(t.feed), a.cfg.Hostname, t.ref.Name, token, url.PathEscape(f.Path))
}

// signedArchive streams an archive named by a signed URL; the feed must still serve its digest, so a
// revocation stops it at once.
func (a *Adapter) signedArchive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	t, ok := a.target(r)
	parts := strings.Split(param(r, "token"), ".")
	invalid := func() {
		http.Error(w, "archive URL is invalid or expired; run terraform init again", http.StatusForbidden)
	}
	if !ok || len(a.cfg.URLKey) == 0 || len(parts) != 3 {
		invalid()
		return
	}
	id, err1 := strconv.ParseInt(parts[0], 10, 64)
	exp, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil || a.deps.Now().Unix() > exp {
		invalid()
		return
	}
	v, err := a.deps.Catalog.GetVersionByID(ctx, core.ID(id))
	if err != nil || v.Ref != t.ref {
		invalid()
		return
	}
	files, err := a.deps.Catalog.ListFiles(ctx, v.ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	filename := param(r, "filename")
	for _, f := range files {
		if f.Path != filename || !hmac.Equal([]byte(parts[2]), []byte(a.archiveMAC(t.feed, v.ID, f.Digest, exp))) {
			continue
		}
		servable, err := a.deps.Catalog.IsServable(ctx, t.feed, f.Digest, a.deps.Now())
		if err != nil {
			a.fail(w, err)
			return
		}
		if !servable {
			a.refuse(w, r, t, v.Name)
			return
		}
		a.stream(w, r, f, nil)
		return
	}
	invalid()
}
