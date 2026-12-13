package blob

import (
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/server/deadline"
)

// Serve writes a blob as the response body under the idle deadline. Range and HEAD are answered when rc can
// seek (every BlobStore's Get). Set Content-Type and other headers before calling.
func Serve(w http.ResponseWriter, r *http.Request, rc io.Reader, size int64) {
	deadline.Stream(r.Context())
	if rs, ok := rc.(io.ReadSeeker); ok {
		http.ServeContent(w, r, "", time.Time{}, rs)
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, rc)
	}
}
