// Package locking owns the shared application mutation lock.
package locking

import "context"

type Locker interface {
	Lock(context.Context, func(context.Context) error) error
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
