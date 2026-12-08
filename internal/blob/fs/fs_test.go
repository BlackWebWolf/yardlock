package fs_test

import (
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/blob/blobtest"
	"github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

func TestConformance(t *testing.T) {
	blobtest.Run(t, func(t *testing.T) core.BlobStore {
		s, err := fs.New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}
