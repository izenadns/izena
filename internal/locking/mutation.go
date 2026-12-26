// Package locking owns the shared application mutation lock.
package locking

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// MembershipMutationLockKey is the stable coordination key for
// all identity, membership, environment-grant, and global-admin mutations.
const MembershipMutationLockKey int64 = 0x495A454E41

// DNSZoneKey uses PostgreSQL's separate two-integer advisory lock space.
// The same upstream can be registered in several environments. A collision
// only delays unrelated writes, never grants access to a registration.
func DNSZoneKey(provider, target, zone string) [2]int32 {
	sum := sha256.Sum256(fmt.Appendf(nil, "izena/dns-zone/v1:%d:%s%d:%s%s", len(provider), provider, len(target), target, zone))
	var key [2]int32
	_, _ = binary.Decode(sum[:], binary.BigEndian, &key)
	return key
}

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
