package app

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/webroutes"
)

// webHandler serves the built UI from dir: index.html for the client-side routes in webroutes.UI,
// built files as they are, and a plain 404 for anything else (registry and API paths never get HTML).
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
		name := strings.TrimPrefix(p, "/")
		if st, err := fs.Stat(root, name); name != "" && err == nil && !st.IsDir() {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if strings.HasPrefix(name, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			files.ServeHTTP(w, r)
			return
		}
		if !webroutes.IsUI(p) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFileFS(w, r, root, "index.html")
	}), nil
}

// uiFirst answers navigations under a UI prefix with the UI before the package-format routes
// ("/packages/npm/x" would otherwise parse as feed "packages"); feeds cannot use those names.
func uiFirst(ui http.Handler) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if (r.Method == http.MethodGet || r.Method == http.MethodHead) && webroutes.IsUI(r.URL.Path) {
				ui.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
