package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/uptrace/bun"
)

type providerAdmission struct {
	bun.BaseModel `bun:"table:provider_admission,alias:provider_admission"`
	Bucket        string `bun:",pk"`
	NextAt        int64
	BlockedUntil  int64
}

// PostgreSQL can wait for a competing debit after statement_timestamp().
// Re-evaluate the clock in the conflict update while holding the row lock.
func (p *Pool) admissionClock() bun.Safe {
	if p.engine == enginePostgres {
		return bun.Safe("CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000000 AS bigint)")
	}
	return sqliteAdmissionClock
}

// AdmitProvider represents a token bucket by the time at which it will be full.
// Each admission adds one interval of debt. A denial never reserves a future
// slot, so a cancelled request cannot starve the next caller.
func (p *Pool) AdmitProvider(ctx context.Context, key string, interval time.Duration, burst int) (time.Duration, bool, error) {
	// A cancelled budget query must not close the advisory lock connection.
	q, err := p.connection()
	if err != nil {
		return 0, false, err
	}
	now := p.admissionClock()
	step := interval.Microseconds()
	allowance := step * int64(burst-1)
	row := providerAdmission{Bucket: key}
	err = q.NewInsert().Model(&row).Value("next_at", "? + ?", now, step).
		On("CONFLICT (bucket) DO UPDATE").
		Set("next_at = CASE WHEN provider_admission.next_at > ? THEN provider_admission.next_at ELSE ? END + ?", now, now, step).
		Where("provider_admission.blocked_until <= ? AND provider_admission.next_at <= ? + ?", now, now, allowance).
		Returning("next_at").Scan(ctx, &row.NextAt)
	if err == nil {
		return 0, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, queryError("admit provider request", err)
	}
	wait, blocked, err := p.providerDelay(ctx, key, allowance)
	return max(time.Millisecond, wait), blocked, err
}

func (p *Pool) providerDelay(ctx context.Context, key string, allowance int64) (time.Duration, bool, error) {
	q, err := p.connection()
	if err != nil {
		return 0, false, err
	}
	var next, block int64
	err = q.NewSelect().Table("provider_admission").ColumnExpr("next_at - ? - ?, blocked_until - ?", allowance, p.clockMicros(), p.clockMicros()).Where("bucket = ?", key).Scan(ctx, &next, &block)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return admissionDelay(max(0, next, block)), block > 0, queryError("read provider budget", err)
}

// HTTP dates can extend beyond the range of time.Duration. Sub saturates.
func admissionDelay(micros int64) time.Duration {
	return time.UnixMicro(micros).Sub(time.Unix(0, 0))
}

func (p *Pool) ProviderDelay(ctx context.Context, key string, interval time.Duration, burst int) (time.Duration, bool, error) {
	return p.providerDelay(ctx, key, interval.Microseconds()*int64(burst-1))
}

func (p *Pool) BlockProvider(ctx context.Context, key string, delay time.Duration, until time.Time) (time.Duration, error) {
	q, err := p.connection()
	if err != nil {
		return 0, err
	}
	now := p.admissionClock()
	insert := q.NewInsert().Model(&providerAdmission{Bucket: key})
	if until.IsZero() {
		insert.Value("blocked_until", "? + ?", now, delay.Microseconds())
	} else {
		insert.Value("blocked_until", "?", until.UnixMicro())
	}
	var remaining int64
	err = insert.On("CONFLICT (bucket) DO UPDATE").
		Set("blocked_until = CASE WHEN provider_admission.blocked_until > excluded.blocked_until THEN provider_admission.blocked_until ELSE excluded.blocked_until END").
		Returning("blocked_until - ?", now).Scan(ctx, &remaining)
	return max(time.Second, admissionDelay(remaining)), queryError("block provider requests", err)
}

func (p *Pool) ExpireProviderBudgets(ctx context.Context) error {
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	now := p.clockMicros()
	_, err = q.NewDelete().Model((*providerAdmission)(nil)).Where("next_at < ? - ? AND blocked_until <= ?", now, time.Hour.Microseconds(), now).Exec(ctx)
	return queryError("expire idle provider budgets", err)
}
