// Package locking owns the shared application mutation lock.
package locking

// MembershipMutationLockKey is the stable PostgreSQL advisory-lock key for
// all identity, membership, environment-grant, and global-admin mutations.
const MembershipMutationLockKey int64 = 0x495A454E41
