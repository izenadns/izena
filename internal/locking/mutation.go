// Package locking owns the shared application mutation lock.
package locking

import (
	"context"
	"errors"
)

// MembershipMutationLockKey is the stable coordination key for
// all identity, membership, environment-grant, and global-admin mutations.
const MembershipMutationLockKey int64 = 0x495A454E41

var ErrInvalidLock = errors.New("invalid mutation lock")

type Locker interface {
	Lock(context.Context, func(context.Context) error) error
}

type keyedLocker interface {
	WithLock(context.Context, int64, func(context.Context) error) error
}

// MutationLocker serializes application identity and grant mutations.
type MutationLocker struct {
	locker keyedLocker
}

func NewMutationLocker(locker keyedLocker) (*MutationLocker, error) {
	if locker == nil {
		return nil, ErrInvalidLock
	}
	return &MutationLocker{locker: locker}, nil
}

func (l *MutationLocker) Lock(ctx context.Context, fn func(context.Context) error) error {
	if fn == nil {
		return ErrInvalidLock
	}
	return l.locker.WithLock(ctx, MembershipMutationLockKey, func(ctx context.Context) error {
		return fn(WithMutationLock(ctx))
	})
}

type mutationLockKey struct{}

// WithMutationLock marks the context passed to the lock holder's callback.
func WithMutationLock(ctx context.Context) context.Context {
	return context.WithValue(ctx, mutationLockKey{}, true)
}

func MutationLockHeld(ctx context.Context) bool {
	held, _ := ctx.Value(mutationLockKey{}).(bool)
	return held
}
