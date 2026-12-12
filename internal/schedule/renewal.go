package schedule

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
)

// DefaultRenewalWindow is how long before expiry an approval is put up for renewal.
const DefaultRenewalWindow = 30 * 24 * time.Hour

// Renewals files renewal requests (catalog.Catalog).
type Renewals interface {
	FileRenewals(ctx context.Context, feed string, window time.Duration, now time.Time) (catalog.RenewalResult, error)
}

// Renew puts approvals that expire within RenewalWindow into one open renewal request per feed.
func (s *Scheduler) Renew(ctx context.Context) error {
	if s.Renewals == nil || s.RenewalWindow <= 0 {
		return nil
	}
	feeds, err := s.Catalog.ListFeeds(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	var errs []error
	for _, f := range feeds {
		res, err := s.Renewals.FileRenewals(ctx, f.Name, s.RenewalWindow, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("renewal %s: %w", f.Name, err))
			continue
		}
		if res.Added > 0 || res.Lapsed > 0 {
			s.log().Info("renewal request updated", "feed", f.Name, "request", res.RequestID, "added", res.Added, "lapsed", res.Lapsed)
		}
	}
	return errors.Join(errs...)
}
