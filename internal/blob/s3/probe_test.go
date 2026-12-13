package s3

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func TestProbeResult(t *testing.T) {
	for code, ok := range map[string]bool{
		"AccessDenied":          true,
		"NoSuchKey":             true,
		"NotFound":              true,
		"Forbidden":             false,
		"InvalidAccessKeyId":    false,
		"SignatureDoesNotMatch": false,
		"ExpiredToken":          false,
		"InternalError":         false,
	} {
		err := fmt.Errorf("op: %w", &smithy.GenericAPIError{Code: code})
		if got := probeResult(err) == nil; got != ok {
			t.Errorf("%s: passes = %v, want %v", code, got, ok)
		}
	}
	if probeResult(errors.New("dial tcp: connection refused")) == nil {
		t.Error("transport error passes")
	}
}

func fakeS3(t *testing.T, status int, code string) *Store {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/quarantine/") {
			t.Errorf("probe asked for %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		if r.Method != http.MethodHead {
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>m</Message></Error>`, code)
		}
	}))
	t.Cleanup(srv.Close)
	c := awss3.New(awss3.Options{
		Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), UsePathStyle: true,
		Credentials:      credentials.NewStaticCredentialsProvider("AKID", "SECRET", ""),
		RetryMaxAttempts: 1,
	})
	return New(c, "bucket")
}

func TestProbe(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		status int
		code   string
		ok     bool
	}{
		{http.StatusForbidden, "AccessDenied", true},
		{http.StatusNotFound, "NoSuchKey", true},
		{http.StatusForbidden, "InvalidAccessKeyId", false},
		{http.StatusForbidden, "SignatureDoesNotMatch", false},
		{http.StatusBadRequest, "ExpiredToken", false},
		{http.StatusInternalServerError, "InternalError", false},
	} {
		err := fakeS3(t, tc.status, tc.code).Probe(ctx)
		if (err == nil) != tc.ok {
			t.Errorf("%d %s: Probe = %v, want ok=%v", tc.status, tc.code, err, tc.ok)
		}
	}
}

func TestStatZoneAccessDeniedIsNotNotFound(t *testing.T) {
	_, err := fakeS3(t, http.StatusForbidden, "AccessDenied").StatZone(context.Background(), core.ZoneQuarantine,
		"sha256:0000000000000000000000000000000000000000000000000000000000000000")
	if err == nil || errors.Is(err, core.ErrNotFound) {
		t.Fatalf("StatZone = %v, want a non-NotFound error", err)
	}
}
