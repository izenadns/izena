package db

import (
	"context"
	"math"
	"time"

	"github.com/uptrace/bun"
)

type authenticationAdmission struct {
	bun.BaseModel `bun:"table:authentication_admission,alias:authentication_admission"`
	Bucket        []byte
	WindowEnd     time.Time
	Attempts      int
}

func (p *Pool) TakeAuthenticationAdmission(ctx context.Context, bucket []byte, maximum int) (bool, time.Duration, error) {
	if len(bucket) != 32 || maximum < 1 || maximum > 10000 {
		return false, 0, ErrInvalidConfig
	}
	row := authenticationAdmission{Bucket: bucket, Attempts: 1}
	var now time.Time
	err := p.inTransaction(ctx, func(ctx context.Context) error {
		dbConn, err := p.queries(ctx)
		if err != nil {
			return err
		}
		now, err = p.databaseNow(ctx, dbConn)
		if err != nil {
			return err
		}
		end := now.Truncate(time.Minute).Add(time.Minute)
		return dbConn.NewInsert().Model(&row).
			Value("window_end", "?", p.dbTime(end)).
			On("CONFLICT (bucket) DO UPDATE").
			Set(`attempts = CASE WHEN authentication_admission.window_end <= ? THEN 1
				WHEN authentication_admission.attempts < ? THEN authentication_admission.attempts + 1
				ELSE ? END`, p.dbTime(now), maximum+1, maximum+1).
			Set(`window_end = CASE WHEN authentication_admission.window_end <= ? THEN excluded.window_end
				ELSE authentication_admission.window_end END`, p.dbTime(now)).
			Returning("window_end, attempts").Scan(ctx)
	})
	if err != nil {
		return false, 0, queryError("take authentication admission", err)
	}
	retry := min(max(1, math.Ceil(row.WindowEnd.Sub(now).Round(time.Millisecond).Seconds())), math.MaxInt32)
	return row.Attempts <= maximum, time.Duration(retry) * time.Second, nil
}

func (p *Pool) DeleteExpiredAdmissionBuckets(ctx context.Context, limit int) (int64, error) {
	if limit < 1 || limit > 256 {
		return 0, ErrInvalidCleanup
	}
	dbConn, err := p.queries(ctx)
	if err != nil {
		return 0, queryError("clean expired admission buckets", err)
	}
	now, err := p.databaseNow(ctx, dbConn)
	if err != nil {
		return 0, queryError("clean expired admission buckets", err)
	}
	rows := dbConn.NewSelect().Model((*authenticationAdmission)(nil)).Column("bucket").
		Where("window_end <= ?", p.dbTime(now.Add(-2*time.Minute))).Order("window_end")
	count, err := p.deleteCleanupBatch(ctx, dbConn, "authentication_admission", "bucket", rows, limit)
	if err != nil {
		return 0, queryError("clean expired admission buckets", err)
	}
	return count, nil
}

func (p *Pool) databaseNow(ctx context.Context, dbConn bun.IDB) (time.Time, error) {
	query := dbConn.NewSelect()
	if p.engine == enginePostgres {
		var now time.Time
		err := query.ColumnExpr("statement_timestamp()").Scan(ctx, &now)
		return now, err
	}
	var micros int64
	err := query.ColumnExpr("cast(unixepoch('subsec') * 1000000 as integer)").Scan(ctx, &micros)
	return time.UnixMicro(micros).UTC(), err
}
