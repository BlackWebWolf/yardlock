//go:build integration

package testutil

import (
	"context"
	"testing"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/minio"
)

func StartMinIO(t *testing.T) (endpoint, accessKey, secretKey string) {
	t.Helper()
	ctx := context.Background()
	accessKey, secretKey = "yardlock", "yardlock-secret"
	c, err := minio.Run(ctx, "cgr.dev/chainguard/minio:latest@sha256:b76ffa2ab2e8ce1e2616995370c6c512c8acca40643f3c4240be6b1a67ae504c",
		minio.WithUsername(accessKey),
		minio.WithPassword(secretKey),
	)
	if c != nil {
		t.Cleanup(func() {
			if err := testcontainers.TerminateContainer(c); err != nil {
				t.Logf("terminate minio: %v", err)
			}
		})
	}
	if err != nil {
		t.Fatalf("start minio: %v", err)
	}
	endpoint, err = c.ConnectionString(ctx)
	if err != nil {
		t.Fatalf("minio endpoint: %v", err)
	}
	return endpoint, accessKey, secretKey
}
