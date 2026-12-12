package api

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"slices"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/lockfile"
)

const (
	// maxParseFile bounds the lock file; the multipart envelope gets a little slack on top.
	maxParseFile = 5 << 20
	maxParseBody = maxParseFile + 64<<10
)

func tooLarge() error {
	return &apiError{http.StatusRequestEntityTooLarge, "invalid", "lock file is larger than 5 MiB"}
}

// parseLockfile turns an uploaded manifest into request items without creating anything.
func (a *API) parseLockfile(w http.ResponseWriter, r *http.Request) {
	if _, err := principal(r); err != nil {
		a.fail(w, r, err)
		return
	}
	body := http.MaxBytesReader(w, r.Body, maxParseBody)
	name, file, err := lockfileInput(r, body)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if name == "" {
		a.fail(w, r, badRequest("filename is required"))
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, maxParseFile+1))
	if err != nil {
		a.fail(w, r, uploadErr(err))
		return
	}
	if len(data) > maxParseFile {
		a.fail(w, r, tooLarge())
		return
	}
	items, warns, err := lockfile.Parse(name, bytes.NewReader(data))
	if err != nil {
		if errors.Is(err, lockfile.ErrUnsupported) {
			err = badRequest(err.Error())
		}
		a.fail(w, r, err)
		return
	}
	if slices.ContainsFunc(items, func(it lockfile.Item) bool { return it.Format == core.FormatOCI }) {
		feeds, err := a.cat.ListFeeds(r.Context())
		if err != nil {
			a.fail(w, r, err)
			return
		}
		items = lockfile.StripOwnRegistry(items, a.ownHosts(r), feedSet(feeds))
	}
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		out = append(out, map[string]any{"format": string(it.Format), "package": it.Package, "version": it.Version})
	}
	warnings := make([]map[string]any, 0, len(warns))
	for _, wn := range warns {
		m := map[string]any{"message": wn.Message}
		if wn.Source != "" {
			m["source"] = wn.Source
		}
		warnings = append(warnings, m)
	}
	writeJSON(w, http.StatusOK, map[string]any{"filename": name, "items": out, "warnings": warnings})
}

// lockfileInput returns the file name and content from a multipart upload (part "file") or from a raw body with ?filename=.
func lockfileInput(r *http.Request, body io.Reader) (string, io.Reader, error) {
	mt, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "multipart/form-data" {
		return r.URL.Query().Get("filename"), body, nil
	}
	if params["boundary"] == "" {
		return "", nil, badRequest("multipart boundary is missing")
	}
	mr := multipart.NewReader(body, params["boundary"])
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			return "", nil, badRequest(`multipart field "file" is required`)
		}
		if err != nil {
			return "", nil, uploadErr(err)
		}
		if part.FormName() != "file" {
			continue
		}
		name := part.FileName()
		if name == "" {
			name = r.URL.Query().Get("filename")
		}
		return name, part, nil
	}
}

func uploadErr(err error) error {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return tooLarge()
	}
	return badRequest("malformed upload: " + err.Error())
}
