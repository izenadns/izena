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

const sqliteAdmissionClock = bun.Safe("CAST(unixepoch('subsec') * 1000000 AS INTEGER)")

func (p *Pool) TakeAuthenticationAdmission(ctx context.Context, bucket []byte, maximum int) (bool, time.Duration, error) {
	if len(bucket) != 32 || maximum < 1 || maximum > 10000 {
		return false, 0, ErrInvalidConfig
	}
	dbConn, err := p.queries(ctx)
	if err != nil {
		return false, 0, queryError("take authentication admission", err)
	}
	// Every clock expression uses the same database time within this upsert.
	clock := bun.Safe("statement_timestamp()")
	windowEnd := bun.Safe("date_trunc('minute', statement_timestamp(), 'UTC') + interval '1 minute'")
	clockMicros := bun.Safe("CAST(EXTRACT(EPOCH FROM statement_timestamp()) * 1000000 AS bigint)")
	if p.engine == engineSQLite {
		clock, clockMicros = sqliteAdmissionClock, sqliteAdmissionClock
		windowEnd = "(" + sqliteAdmissionClock + " / 60000000 + 1) * 60000000"
	}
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

func (p *Pool) admissionCleanupCutoff() bun.Safe {
	if p.engine == engineSQLite {
		return sqliteAdmissionClock + " - 120000000"
	}
	return "statement_timestamp() - interval '2 minutes'"
}
