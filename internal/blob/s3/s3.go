package s3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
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

var (
	_ core.BlobStore   = (*Store)(nil)
	_ blob.Prober      = (*Store)(nil)
	_ blob.ZoneStatter = (*Store)(nil)
	_ blob.Lister      = (*Store)(nil)
)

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
	size := aws.ToInt64(out.ContentLength)
	obj := &object{ctx: ctx, s: s, key: key, size: size, body: out.Body}
	return obj, core.BlobInfo{Digest: d, Size: size, Zone: z}, nil
}

// object reads an S3 object and seeks by reopening it with a Range request from the new offset.
type object struct {
	ctx    context.Context
	s      *Store
	key    string
	size   int64
	pos    int64
	body   io.ReadCloser
	bodyAt int64
}

func (o *object) Read(p []byte) (int, error) {
	if o.body != nil && o.bodyAt != o.pos {
		_ = o.body.Close()
		o.body = nil
	}
	if o.pos >= o.size {
		return 0, io.EOF
	}
	if o.body == nil {
		out, err := o.s.client.GetObject(o.ctx, &awss3.GetObjectInput{
			Bucket: &o.s.bucket, Key: &o.key, Range: aws.String(fmt.Sprintf("bytes=%d-", o.pos)),
		})
		if err != nil {
			return 0, notFound(err)
		}
		o.body, o.bodyAt = out.Body, o.pos
	}
	n, err := o.body.Read(p)
	o.pos += int64(n)
	o.bodyAt = o.pos
	if errors.Is(err, io.EOF) && o.pos < o.size {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (o *object) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += o.pos
	case io.SeekEnd:
		offset += o.size
	default:
		return 0, fmt.Errorf("seek: invalid whence %d", whence)
	}
	if offset < 0 {
		return 0, fmt.Errorf("seek: negative position %d", offset)
	}
	o.pos = offset
	return offset, nil
}

func (o *object) Close() error {
	if o.body == nil {
		return nil
	}
	err := o.body.Close()
	o.body = nil
	return err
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

func (s *Store) StatZone(ctx context.Context, z core.Zone, d core.Digest) (core.BlobInfo, error) {
	return s.head(ctx, z, d)
}

// Probe GETs a never-stored key. AccessDenied still proves S3 answered a validly signed request:
// a role without s3:ListBucket gets 403 for missing keys it could otherwise read. GET, not HEAD,
// because a HEAD 403 has no body, so AccessDenied and bad credentials both decode as "Forbidden".
func (s *Store) Probe(ctx context.Context) error {
	key, err := blob.Key(core.ZoneQuarantine, blob.ProbeDigest)
	if err != nil {
		return err
	}
	out, err := s.client.GetObject(ctx, &awss3.GetObjectInput{Bucket: &s.bucket, Key: &key})
	if err == nil {
		return out.Body.Close()
	}
	return probeResult(err)
}

func probeResult(err error) error {
	if errors.Is(notFound(err), core.ErrNotFound) || isAccessDenied(err) {
		return nil
	}
	return err
}

func isAccessDenied(err error) bool {
	var ae smithy.APIError
	return errors.As(err, &ae) && ae.ErrorCode() == "AccessDenied"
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

func (s *Store) List(ctx context.Context, z core.Zone, fn func(blob.Entry) error) error {
	prefix := string(z) + "/sha256/"
	p := awss3.NewListObjectsV2Paginator(s.client, &awss3.ListObjectsV2Input{Bucket: &s.bucket, Prefix: &prefix})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, o := range page.Contents {
			d := core.Digest("sha256:" + strings.TrimPrefix(aws.ToString(o.Key), prefix))
			if _, _, err := blob.Parse(d); err != nil {
				continue
			}
			if err := fn(blob.Entry{Digest: d, Size: aws.ToInt64(o.Size), ModTime: aws.ToTime(o.LastModified)}); err != nil {
				return err
			}
		}
	}
	return nil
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
