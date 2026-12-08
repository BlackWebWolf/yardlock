package s3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

type Store struct {
	client  *awss3.Client
	presign *awss3.PresignClient
	bucket  string
}

var _ core.BlobStore = (*Store)(nil)

// New wraps an S3 client. For S3-compatible stores (SeaweedFS, Ceph RGW, Garage) use a client with BaseEndpoint and UsePathStyle set.
func New(client *awss3.Client, bucket string) *Store {
	return &Store{client: client, presign: awss3.NewPresignClient(client), bucket: bucket}
}

func (s *Store) Put(ctx context.Context, want core.Digest, r io.Reader) (core.BlobInfo, error) {
	f, got, size, err := blob.Spool("", want, r)
	if err != nil {
		return core.BlobInfo{}, err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	defer func() { _ = f.Close() }()
	if info, err := s.Stat(ctx, got); err == nil {
		return info, nil
	} else if !errors.Is(err, core.ErrNotFound) {
		return core.BlobInfo{}, err
	}
	key, err := blob.Key(core.ZoneQuarantine, got)
	if err != nil {
		return core.BlobInfo{}, err
	}
	_, err = s.client.PutObject(ctx, &awss3.PutObjectInput{
		Bucket:        &s.bucket,
		Key:           &key,
		Body:          f,
		ContentLength: aws.Int64(size),
	})
	if err != nil {
		return core.BlobInfo{}, err
	}
	return core.BlobInfo{Digest: got, Size: size, Zone: core.ZoneQuarantine}, nil
}

func (s *Store) Get(ctx context.Context, z core.Zone, d core.Digest) (io.ReadCloser, core.BlobInfo, error) {
	key, err := blob.Key(z, d)
	if err != nil {
		return nil, core.BlobInfo{}, err
	}
	out, err := s.client.GetObject(ctx, &awss3.GetObjectInput{Bucket: &s.bucket, Key: &key})
	if err != nil {
		return nil, core.BlobInfo{}, notFound(err)
	}
	return out.Body, core.BlobInfo{Digest: d, Size: aws.ToInt64(out.ContentLength), Zone: z}, nil
}

func (s *Store) head(ctx context.Context, z core.Zone, d core.Digest) (core.BlobInfo, error) {
	key, err := blob.Key(z, d)
	if err != nil {
		return core.BlobInfo{}, err
	}
	out, err := s.client.HeadObject(ctx, &awss3.HeadObjectInput{Bucket: &s.bucket, Key: &key})
	if err != nil {
		return core.BlobInfo{}, notFound(err)
	}
	return core.BlobInfo{Digest: d, Size: aws.ToInt64(out.ContentLength), Zone: z}, nil
}

func (s *Store) Stat(ctx context.Context, d core.Digest) (core.BlobInfo, error) {
	for _, z := range []core.Zone{core.ZoneApproved, core.ZoneQuarantine} {
		info, err := s.head(ctx, z, d)
		if err == nil {
			return info, nil
		}
		if !errors.Is(err, core.ErrNotFound) {
			return core.BlobInfo{}, err
		}
	}
	return core.BlobInfo{}, fmt.Errorf("blob %s: %w", d, core.ErrNotFound)
}

func (s *Store) Promote(ctx context.Context, d core.Digest) error {
	if _, err := s.head(ctx, core.ZoneApproved, d); err == nil {
		return nil
	} else if !errors.Is(err, core.ErrNotFound) {
		return err
	}
	src, err := blob.Key(core.ZoneQuarantine, d)
	if err != nil {
		return err
	}
	dst, _ := blob.Key(core.ZoneApproved, d)
	_, err = s.client.CopyObject(ctx, &awss3.CopyObjectInput{
		Bucket:     &s.bucket,
		Key:        &dst,
		CopySource: aws.String(s.bucket + "/" + src),
	})
	return notFound(err)
}

func (s *Store) PresignGet(ctx context.Context, d core.Digest, ttl time.Duration) (string, error) {
	if _, err := s.head(ctx, core.ZoneApproved, d); err != nil {
		return "", err
	}
	key, _ := blob.Key(core.ZoneApproved, d)
	req, err := s.presign.PresignGetObject(ctx, &awss3.GetObjectInput{Bucket: &s.bucket, Key: &key}, awss3.WithPresignExpires(ttl))
	if err != nil {
		return "", err
	}
	return req.URL, nil
}

func (s *Store) Delete(ctx context.Context, z core.Zone, d core.Digest) error {
	key, err := blob.Key(z, d)
	if err != nil {
		return err
	}
	_, err = s.client.DeleteObject(ctx, &awss3.DeleteObjectInput{Bucket: &s.bucket, Key: &key})
	if errors.Is(notFound(err), core.ErrNotFound) {
		return nil
	}
	return err
}

func notFound(err error) error {
	if err == nil {
		return nil
	}
	var nsk *types.NoSuchKey
	var nf *types.NotFound
	var ae smithy.APIError
	if errors.As(err, &nsk) || errors.As(err, &nf) ||
		(errors.As(err, &ae) && (ae.ErrorCode() == "NoSuchKey" || ae.ErrorCode() == "NotFound")) {
		return fmt.Errorf("%w: %w", core.ErrNotFound, err)
	}
	return err
}
