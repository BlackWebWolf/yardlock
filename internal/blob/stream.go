package blob

import (
	"context"
	"errors"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// StreamOnly hides PresignGet, so adapters stream approved blobs through the gateway instead of redirecting
// clients to the store.
func StreamOnly(s core.BlobStore) core.BlobStore { return streamOnly{s} }

type streamOnly struct{ core.BlobStore }

func (streamOnly) PresignGet(context.Context, core.Digest, time.Duration) (string, error) {
	return "", errors.ErrUnsupported
}
