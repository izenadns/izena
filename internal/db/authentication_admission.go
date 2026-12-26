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
	dbConn, err := p.queries(ctx)
	if err != nil {
		return false, 0, queryError("take authentication admission", err)
	}
	ctx, cancel := p.QueryContext(ctx)
	defer cancel()
	// Bound contention before checkout. A caller already holding a transaction
	// or lock session must never queue behind a writer waiting for that session.
	if _, pooled := dbConn.(*bun.DB); p.engine == enginePostgres && pooled {
		select {
		case p.admissionWriters <- struct{}{}:
			defer func() { <-p.admissionWriters }()
		case <-ctx.Done():
			return false, 0, queryError("take authentication admission", ctx.Err())
		}
	}
	// Every clock expression uses the same database time within this upsert.
	clock := p.statementTime()
	windowEnd := p.admissionWindowEnd()
	clockMicros := p.clockMicros()
	row := authenticationAdmission{Bucket: bucket, Attempts: 1}
	var nowMicros int64
	err = dbConn.NewInsert().Model(&row).
		Value("window_end", "?", windowEnd).
		On("CONFLICT (bucket) DO UPDATE").
		Set(`attempts = CASE WHEN authentication_admission.window_end <= ? THEN 1
			WHEN authentication_admission.attempts < ? THEN authentication_admission.attempts + 1
			ELSE ? END`, clock, maximum+1, maximum+1).
		Set(`window_end = CASE WHEN authentication_admission.window_end <= ? THEN excluded.window_end
			ELSE authentication_admission.window_end END`, clock).
		Returning("window_end, attempts, ?", clockMicros).Scan(ctx, &row.WindowEnd, &row.Attempts, &nowMicros)
	if err != nil {
		return false, 0, queryError("take authentication admission", err)
	}
	retry := min(max(1, math.Ceil(row.WindowEnd.Sub(time.UnixMicro(nowMicros)).Round(time.Millisecond).Seconds())), math.MaxInt32)
	return row.Attempts <= maximum, time.Duration(retry) * time.Second, nil
}
