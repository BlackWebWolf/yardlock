package app

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
)

// webHandler serves the built UI from dir; unknown paths get index.html (client-side routing),
// except under API, auth and registry prefixes, which answer a plain 404.
func webHandler(dir string) (http.Handler, error) {
	root := os.DirFS(dir)
	if _, err := fs.Stat(root, "index.html"); err != nil {
		return nil, errors.New("web dir: index.html not found in " + dir)
	}
	files := http.FileServerFS(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		p := path.Clean("/" + r.URL.Path)
		for _, pre := range []string{"/api/", "/auth/", "/v2/"} {
			if strings.HasPrefix(p+"/", pre) {
				http.NotFound(w, r)
				return
			}
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		name := strings.TrimPrefix(p, "/")
		if st, err := fs.Stat(root, name); name == "" || err != nil || st.IsDir() {
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFileFS(w, r, root, "index.html")
			return
		}
		if strings.HasPrefix(name, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	}), nil
}
