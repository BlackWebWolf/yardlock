//go:build integration

package s3_test

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/BlackWebWolf/yardlock/internal/blob/blobtest"
	"github.com/BlackWebWolf/yardlock/internal/blob/s3"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

func TestConformanceMinIO(t *testing.T) {
	endpoint, ak, sk := testutil.StartMinIO(t)
	if !strings.Contains(endpoint, "://") {
		endpoint = "http://" + endpoint
	}
	client := awss3.New(awss3.Options{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider(ak, sk, ""),
		BaseEndpoint: aws.String(endpoint),
		UsePathStyle: true,
	})
	n := 0
	blobtest.Run(t, func(t *testing.T) core.BlobStore {
		n++
		bucket := "blobs-" + string(rune('a'+n))
		if _, err := client.CreateBucket(context.Background(), &awss3.CreateBucketInput{Bucket: &bucket}); err != nil {
			t.Fatal(err)
		}
		return s3.New(client, bucket)
	})
}
