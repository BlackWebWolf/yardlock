package tfmodule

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

	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
)

// ArchiveURLTTL is how long an archive URL handed out by /download stays valid.
const ArchiveURLTTL = 10 * time.Minute

// MountPublic registers the archive route outside authentication: terraform and tofu send no credentials when
// they download the X-Terraform-Get URL, so the URL itself carries a short-lived signature.
func (a *Adapter) MountPublic(r core.Router) {
	r.Handle(prefix+"/archive/{token}/{file}", http.HandlerFunc(a.archive))
}

func (a *Adapter) mac(feed string, versionID core.ID, d core.Digest, exp int64, mode string) string {
	m := hmac.New(sha256.New, a.cfg.URLKey)
	_, _ = fmt.Fprintf(m, "terraform-module-archive\x00%s\x00%d\x00%s\x00%d\x00%s", feed, versionID, d, exp, mode)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func modeOf(shadow bool) string {
	if shadow {
		return "s"
	}
	return "e"
}

func (a *Adapter) archiveURL(feed string, v core.Version, f core.VersionFile, shadow bool) string {
	exp := a.deps.Now().Add(ArchiveURLTTL).Unix()
	mode := modeOf(shadow)
	token := fmt.Sprintf("%d.%d.%s.%s", v.ID, exp, mode, a.mac(feed, v.ID, f.Digest, exp, mode))
	return strings.TrimRight(a.cfg.BaseURL, "/") + "/" + url.PathEscape(feed) + "/terraform-module/archive/" + token + "/" + url.PathEscape(f.Path)
}

type token struct {
	versionID core.ID
	exp       int64
	shadow    bool
	mac       string
}

func parseToken(s string) (token, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 4 || (parts[2] != "e" && parts[2] != "s") {
		return token{}, false
	}
	id, err1 := strconv.ParseInt(parts[0], 10, 64)
	exp, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil {
		return token{}, false
	}
	return token{versionID: core.ID(id), exp: exp, shadow: parts[2] == "s", mac: parts[3]}, true
}

func (a *Adapter) archive(w http.ResponseWriter, r *http.Request) {
	if !getOnly(w, r) {
		return
	}
	ctx := r.Context()
	feed, file := param(r, "feed"), param(r, "file")
	tok, ok := parseToken(param(r, "token"))
	if !ok || len(a.cfg.URLKey) == 0 || a.deps.Now().Unix() > tok.exp {
		a.denied(w, "archive URL is invalid or expired; run terraform init again")
		return
	}
	v, err := a.deps.Catalog.GetVersionByID(ctx, tok.versionID)
	if err != nil {
		a.denied(w, "archive URL is invalid or expired; run terraform init again")
		return
	}
	files, err := a.deps.Catalog.ListFiles(ctx, v.ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	var f core.VersionFile
	for _, vf := range files {
		if vf.Path == file && hmac.Equal([]byte(tok.mac), []byte(a.mac(feed, v.ID, vf.Digest, tok.exp, modeOf(tok.shadow)))) {
			f = vf
		}
	}
	if f.Digest == "" {
		a.denied(w, "archive URL is invalid or expired; run terraform init again")
		return
	}
	zone := core.ZoneApproved
	if tok.shadow {
		if blocked.Denied(v.State) {
			a.denied(w, "version was rejected or revoked")
			return
		}
		info, err := a.deps.Blobs.Stat(ctx, f.Digest)
		if err != nil {
			a.fail(w, err)
			return
		}
		zone = info.Zone
	} else {
		servable, err := a.deps.Catalog.IsServable(ctx, feed, f.Digest, a.deps.Now())
		if err != nil {
			a.fail(w, err)
			return
		}
		if !servable {
			a.denied(w, "version is no longer approved in feed "+feed)
			return
		}
	}
	rc, info, err := a.deps.Blobs.Get(ctx, zone, f.Digest)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer func() { _ = rc.Close() }()
	w.Header().Set("Content-Type", f.MediaType)
	w.Header().Set("Cache-Control", "no-store")
	blob.Serve(w, r, rc, info.Size)
}

func (a *Adapter) denied(w http.ResponseWriter, msg string) {
	writeJSON(w, http.StatusForbidden, map[string]any{"errors": []string{"Yardlock: " + msg}})
}
