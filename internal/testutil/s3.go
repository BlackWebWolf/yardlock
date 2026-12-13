//go:build integration

package testutil

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const seaweedImage = "chrislusf/seaweedfs:4.57@sha256:ac75168c58bd25cb9a01ae7e41647373c53a20894ed5696f3aa2d17f12a29e6f"

// StartS3 runs a SeaweedFS S3 gateway and returns its host:port and credentials.
func StartS3(t *testing.T) (endpoint, accessKey, secretKey string) {
	t.Helper()
	ctx := context.Background()
	accessKey, secretKey = "yardlock", "yardlock-secret"
	cfg := `{"identities":[{"name":"yardlock","credentials":[{"accessKey":"` + accessKey +
		`","secretKey":"` + secretKey + `"}],"actions":["Admin","Read","Write","List","Tagging"]}]}`
	// The image defaults to -volume.max=0 (free disk / 1 GiB) and every bucket grows 7 volumes, so on a small CI disk
	// later buckets get no volume and PutObject returns 500. Fixed count on a capped tmpfs keeps it host-independent.
	c, err := testcontainers.Run(ctx, seaweedImage,
		testcontainers.WithCmd("server", "-s3", "-s3.port=8333", "-s3.config=/etc/seaweedfs/s3.json",
			"-volume.max=100", "-master.volumeSizeLimitMB=64"),
		testcontainers.WithExposedPorts("8333/tcp"),
		testcontainers.WithTmpfs(map[string]string{"/data": "size=1g"}),
		testcontainers.WithFiles(testcontainers.ContainerFile{
			Reader:            strings.NewReader(cfg),
			ContainerFilePath: "/etc/seaweedfs/s3.json",
			FileMode:          0o644,
		}),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/").WithPort("8333/tcp").
			WithStatusCodeMatcher(func(s int) bool { return s > 0 && s < 500 })),
	)
	if c != nil {
		t.Cleanup(func() {
			if t.Failed() {
				if rc, lerr := c.Logs(context.Background()); lerr == nil {
					b, _ := io.ReadAll(rc)
					_ = rc.Close()
					t.Logf("s3 logs:\n%s", b)
				}
			}
			if err := testcontainers.TerminateContainer(c); err != nil {
				t.Logf("terminate s3: %v", err)
			}
		})
	}
	if err != nil {
		t.Fatalf("start s3: %v", err)
	}
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatalf("s3 host: %v", err)
	}
	port, err := c.MappedPort(ctx, "8333/tcp")
	if err != nil {
		t.Fatalf("s3 port: %v", err)
	}
	return net.JoinHostPort(host, port.Port()), accessKey, secretKey
}
