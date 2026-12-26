package db

import (
	"context"
	"time"

	"github.com/izenadns/izena/internal/locking"
)

func (s *advisorySession) try(ctx context.Context, renew *time.Time) (bool, error) {
	conn := s.conn.Conn
	if s.shared {
		return s.tryShared(ctx)
	}
	// Migrations acquire this same lock before system_state exists.
	var ready bool
	err := conn.QueryRowContext(ctx, tryMutationLock+", to_regclass('system_state') IS NOT NULL", locking.MembershipMutationLockKey).Scan(&s.membership, &ready)
	if err != nil || !ready {
		return s.membership, err
	}
	if s.membership {
		if !renew.IsZero() {
			_, err = conn.ExecContext(ctx, "DELETE FROM system_state WHERE key = 'resource.exclusive_until'")
		}
		return true, err
	}

	if time.Now().Before(*renew) {
		return false, nil
	}
	// Give exclusive waiters a turn under sustained shared traffic. This
	// hint expires on the database clock if the waiter disappears.
	_, err = conn.ExecContext(ctx, `INSERT INTO system_state (key, value)
			VALUES ('resource.exclusive_until', int8send((extract(epoch FROM clock_timestamp()) * 1000000)::bigint + 500000))
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`)
	*renew = time.Now().Add(150 * time.Millisecond)
	return false, err
}

func (s *advisorySession) tryShared(ctx context.Context) (bool, error) {
	conn := s.conn.Conn
	err := conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock_shared($1)", locking.MembershipMutationLockKey).Scan(&s.membership)
	if err != nil || !s.membership {
		return false, err
	}
	var yield bool
	err = conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM system_state
		WHERE key = 'resource.exclusive_until' AND value > int8send((extract(epoch FROM clock_timestamp()) * 1000000)::bigint))`).Scan(&yield)
	if err != nil || yield || s.targetKey == nil {
		return !yield, err
	}
	key, err := s.targetKey(s, ctx)
	if err != nil {
		return false, err
	}
	var acquired bool
	err = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1, $2)", key[0], key[1]).Scan(&acquired)
	if acquired {
		s.target = &key
	}
	return acquired, err
}
