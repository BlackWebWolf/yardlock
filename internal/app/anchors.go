package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/scan"
)

// OpenAnchorStore returns the audit anchor sink: audit-anchors/ in YARDLOCK_AUDIT_ANCHOR_BUCKET (default
// the blob bucket), or BLOB_FS_ROOT/audit-anchors for the fs backend.
func OpenAnchorStore(ctx context.Context, cfg config.Config) (audit.AnchorStore, error) {
	switch cfg.BlobBackend {
	case "fs":
		return audit.DirAnchors(filepath.Join(cfg.BlobFSRoot, filepath.FromSlash(audit.AnchorPrefix))), nil
	case "s3":
		client, err := newS3Client(ctx, cfg)
		if err != nil {
			return nil, err
		}
		bucket := cfg.AuditAnchorBucket
		if bucket == "" {
			bucket = cfg.S3Bucket
		}
		return &s3Anchors{client: client, bucket: bucket, retention: cfg.AuditAnchorRetention}, nil
	}
	return nil, fmt.Errorf("audit anchors need YARDLOCK_BLOB_BACKEND (s3 or fs)")
}

type s3Anchors struct {
	client    *awss3.Client
	bucket    string
	retention time.Duration
}

func (s *s3Anchors) PutAnchor(ctx context.Context, name string, body []byte) error {
	in := &awss3.PutObjectInput{
		Bucket: aws.String(s.bucket), Key: aws.String(audit.AnchorPrefix + name),
		Body: bytes.NewReader(body), ContentType: aws.String("application/json"),
		ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	}
	if s.retention > 0 {
		in.ObjectLockMode = types.ObjectLockModeCompliance
		in.ObjectLockRetainUntilDate = aws.Time(time.Now().Add(s.retention))
	}
	_, err := s.client.PutObject(ctx, in)
	return err
}

func (s *s3Anchors) ListAnchors(ctx context.Context) ([][]byte, error) {
	var out [][]byte
	p := awss3.NewListObjectsV2Paginator(s.client, &awss3.ListObjectsV2Input{
		Bucket: aws.String(s.bucket), Prefix: aws.String(audit.AnchorPrefix)})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, o := range page.Contents {
			b, err := s.get(ctx, aws.ToString(o.Key))
			if err != nil {
				return nil, err
			}
			out = append(out, b)
		}
	}
	return out, nil
}

const maxAnchorObject = 4 << 10

func (s *s3Anchors) get(ctx context.Context, key string) ([]byte, error) {
	o, err := s.client.GetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)})
	if err != nil {
		return nil, fmt.Errorf("get %s: %w", key, err)
	}
	defer func() { _ = o.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(o.Body, maxAnchorObject+1))
	if err == nil && len(b) > maxAnchorObject {
		err = fmt.Errorf("%s: larger than %d bytes", key, maxAnchorObject)
	}
	return b, err
}

func auditLog(ctx context.Context, cfg config.Config) (*audit.Log, func(), error) {
	if err := cfg.Require(config.RoleAudit); err != nil {
		return nil, nil, err
	}
	pool, err := pgxpool.New(ctx, cfg.DSN(config.RoleAudit))
	if err != nil {
		return nil, nil, fmt.Errorf("database: %w", err)
	}
	return audit.New(pool), pool.Close, nil
}

// AuditAnchor verifies the chain against the stored anchors and writes a signed anchor of the head
// (`yardlock audit anchor`, run periodically). wrote is false when the head was already anchored.
func AuditAnchor(ctx context.Context, cfg config.Config, now time.Time) (a audit.Anchor, wrote bool, err error) {
	if cfg.AuditAnchorKeyFile == "" {
		return a, false, fmt.Errorf("YARDLOCK_AUDIT_ANCHOR_KEY_FILE is required")
	}
	key, err := scan.LoadKey(cfg.AuditAnchorKeyFile)
	if err != nil {
		return a, false, fmt.Errorf("anchor key: %w", err)
	}
	trusted, err := audit.TrustedKeys(cfg.AuditAnchorTrustedKeys)
	if err != nil {
		return a, false, err
	}
	store, err := OpenAnchorStore(ctx, cfg)
	if err != nil {
		return a, false, err
	}
	l, closeFn, err := auditLog(ctx, cfg)
	if err != nil {
		return a, false, err
	}
	defer closeFn()
	return l.WriteAnchor(ctx, store, key, trusted, now)
}

// AuditVerify verifies the chain in [from, to]; with anchors it verifies the whole chain against
// every stored anchor signed by YARDLOCK_AUDIT_ANCHOR_TRUSTED_KEYS.
func AuditVerify(ctx context.Context, cfg config.Config, from, to int64, anchors bool) (audit.AnchorReport, error) {
	l, closeFn, err := auditLog(ctx, cfg)
	if err != nil {
		return audit.AnchorReport{}, err
	}
	defer closeFn()
	if !anchors {
		return audit.AnchorReport{}, l.Verify(ctx, from, to)
	}
	if len(cfg.AuditAnchorTrustedKeys) == 0 {
		return audit.AnchorReport{}, fmt.Errorf("--anchors needs YARDLOCK_AUDIT_ANCHOR_TRUSTED_KEYS")
	}
	trusted, err := audit.TrustedKeys(cfg.AuditAnchorTrustedKeys)
	if err != nil {
		return audit.AnchorReport{}, err
	}
	store, err := OpenAnchorStore(ctx, cfg)
	if err != nil {
		return audit.AnchorReport{}, err
	}
	as, err := audit.LoadAnchors(ctx, store, trusted)
	if err != nil {
		return audit.AnchorReport{}, err
	}
	return l.VerifyAnchors(ctx, as)
}
