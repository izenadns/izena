package locking

// MembershipMutationLockKey is the uppercase ASCII application name in
// big-endian order. Replicas share this key for migrations and access changes.
const MembershipMutationLockKey int64 = 0x495A454E41
