package db

import (
	"context"
	"database/sql"
	"errors"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/locking"
)

// DNSWriteCapacity is the number of independent writes that can hold
// locks on this pool. SQLite serializes all writers.
func (p *Pool) DNSWriteCapacity() int {
	return max(1, cap(p.dnsWriters))
}

// LockDNS protects an existing-zone operation against revocation and competing
// writes to the same zone through any registration. Zone lifecycle uses Lock.
func (p *Pool) LockDNS(ctx context.Context, server uuid.UUID, zoneKey string, run func(context.Context) error) error {
	if server == uuid.Nil {
		return ErrInvalidLock
	}
	request := lockRequest{shared: zoneKey != "", parentID: server, itemKey: zoneKey}
	if request.shared {
		request.slots = p.dnsWriters
		request.targetKey = (*advisorySession).zoneLockKey
	}
	return p.lock(ctx, request, run)
}

func (s *advisorySession) zoneLockKey(ctx context.Context) ([2]int32, error) {
	conn := s.conn.Conn
	var provider, target string
	err := conn.QueryRowContext(ctx, "SELECT provider_id, target_key FROM servers WHERE id = $1 AND target_key <> ''", s.parentID).Scan(&provider, &target)
	if errors.Is(err, sql.ErrNoRows) {
		s.missingTarget = true
		return [2]int32{}, ErrServerNotFound
	}
	if err != nil {
		return [2]int32{}, err
	}
	return locking.DNSZoneKey(provider, target, s.itemKey), nil
}
