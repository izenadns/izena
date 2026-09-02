package db

import (
	"context"
	"time"

	"github.com/izenadns/izena/internal/db/sqlc"
)

func (p *Pool) TakeAuthenticationAdmission(ctx context.Context, bucket []byte, maximum int) (bool, time.Duration, error) {
	if len(bucket) != 32 || maximum < 1 || maximum > 10000 {
		return false, 0, ErrInvalidConfig
	}
	row, err := p.queries(ctx).TakeAuthenticationAdmission(ctx, sqlc.TakeAuthenticationAdmissionParams{Bucket: bucket, Maximum: int32(maximum)})
	if err != nil {
		return false, 0, &Error{Operation: "take authentication admission", Kind: ErrQuery, cause: err}
	}
	return row.Allowed, time.Duration(row.RetryAfterSeconds) * time.Second, nil
}

func (p *Pool) DeleteExpiredAdmissionBuckets(ctx context.Context, limit int) (int64, error) {
	if limit < 1 || limit > 256 {
		return 0, ErrInvalidCleanup
	}
	count, err := p.queries(ctx).DeleteExpiredAdmissionBuckets(ctx, int32(limit))
	if err != nil {
		return 0, &Error{Operation: "clean expired admission buckets", Kind: ErrQuery, cause: err}
	}
	return count, nil
}
