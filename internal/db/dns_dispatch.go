package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/locking"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/uptrace/bun"
)

// DispatchEffect describes what must be withheld across replicas even if the
// sender disappears. It contains neither a command nor an audit action.
type DispatchEffect string

const (
	MaintenanceDispatch DispatchEffect = "maintenance"
	CountDispatch       DispatchEffect = "counts"
	SigningDispatch     DispatchEffect = "signing"
	MembershipDispatch  DispatchEffect = "membership"
	CreateDispatch      DispatchEffect = "create"
	DeleteDispatch      DispatchEffect = "delete"
)

type DNSDispatch struct {
	ID, ServerID, EndpointID uuid.UUID
	RouteRevision            uint64
	ZoneKey, Apex            string
	Effect                   DispatchEffect
	previous                 []byte
}

// PostgreSQL can drop an idle advisory-lock session during a provider call.
// Check the pinned session only on slow writes. Cancellation cannot recall a
// request already accepted upstream, so its outcome remains uncertain.
func (p *Pool) watchDNSLock(parent context.Context, conn *sql.Conn) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				err := conn.Raw(func(raw any) error {
					pg := raw.(*stdlib.Conn).Conn().PgConn()
					if ctx.Err() != nil || pg.IsBusy() || pg.TxStatus() != 'I' {
						return nil
					}
					// Ping the pinned connection directly. The stdlib wrapper
					// releases it on error before the lock owner can clean up.
					probe, stop := context.WithTimeout(parent, min(time.Second, p.queryTimeout))
					defer stop()
					return pg.Ping(probe)
				})
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, func() { cancel(); <-done }
}

var ErrDispatchBusy = errors.New("DNS write in progress")

func (p *Pool) activeDispatches(q bun.IDB, serverID uuid.UUID) *bun.SelectQuery {
	return q.NewSelect().TableExpr("servers s").
		Join("JOIN dns_dispatch_targets d ON d.provider_id = s.provider_id AND d.target_key = s.target_key").
		Where("s.id = ? AND d.deadline > ?", serverID, p.clockMicros())
}

// CheckDNSDispatch is checked before provider preflight and again at admission.
// Losing the session lock cannot release an uncertain write before its deadline.
func (p *Pool) CheckDNSDispatch(ctx context.Context, serverID uuid.UUID, zoneKey string) error {
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	active := p.activeDispatches(q, serverID)
	if zoneKey != "" {
		active.Where("d.zone_key = '' OR d.zone_key = ?", zoneKey)
	}
	busy, err := active.Exists(ctx)
	if err != nil {
		return queryError("check conflicting DNS dispatch", err)
	}
	if busy {
		return ErrDispatchBusy
	}
	return nil
}

// Reserve once, under the same lock as the live provider comparison. Only
// a successful commit authorizes the caller to proceed.
func (p *Pool) BeginDNSDispatch(ctx context.Context, d *DNSDispatch) error {
	scope := p.lockScope(ctx)
	lifecycle := d.Effect == CreateDispatch || d.Effect == DeleteDispatch
	if scope == nil || scope.server != d.ServerID || !locking.MutationLockHeld(ctx) || p.transaction(ctx) != nil ||
		scope.shared == lifecycle || scope.shared && scope.zoneKey != d.ZoneKey {
		return ErrInvalidLock
	}
	return p.cacheWrite(ctx, d.ZoneKey, func(ctx context.Context, q bun.Tx) error {
		// Health updates take these locks before the selected route.
		var aliases []uuid.UUID
		if d.Effect != MaintenanceDispatch {
			var err error
			aliases, err = p.lockAliasWork(ctx, q, d.ServerID)
			if err != nil {
				return err
			}
		}
		if err := p.checkRoute(ctx, q, d.ServerID, d.EndpointID, d.RouteRevision); err != nil {
			return err
		}
		if err := p.CheckDNSDispatch(ctx, d.ServerID, d.ZoneKey); err != nil {
			return err
		}
		if d.EndpointID != uuid.Nil {
			if err := p.recordDispatchEndpoint(ctx, q, d.ID, d.EndpointID); err != nil {
				return err
			}
		}
		deadline, ok := ctx.Deadline()
		remaining := time.Until(deadline).Microseconds()
		if !ok || remaining <= 0 {
			return context.DeadlineExceeded
		}
		err := requireDispatchChange(q.ExecContext(ctx, `INSERT INTO dns_dispatch_targets (id, provider_id, target_key, deadline, zone_key, effect)
			SELECT a.id, s.provider_id, s.target_key, ? + ?, ?, ?
			FROM servers s
			JOIN audit_events a ON a.server_id = s.id AND a.environment_id = s.environment_id
			WHERE s.id = ? AND s.target_key <> '' AND a.id = ? AND a.status = 'started'`,
			p.clockMicros(), remaining, d.ZoneKey, d.Effect, d.ServerID, d.ID))
		if err != nil {
			return err
		}
		if d.Effect == CreateDispatch {
			err := q.NewSelect().TableExpr("dns_dispatch_targets s").ColumnExpr("m.value").
				Join("LEFT JOIN system_state m ON m.key = "+storeContextKey).Where("s.id = ?", d.ID).Scan(ctx, &d.previous)
			if err != nil {
				return queryError("read prior edit condition", err)
			}
		}
		if lifecycle {
			if err := p.rotateZoneContext(ctx, d.ID, d.ZoneKey); err != nil {
				return err
			}
		}
		for _, id := range aliases {
			if d.ZoneKey == "" && d.Apex == "" {
				err = p.discardInventory(ctx, q, id)
			} else {
				err = p.markInventory(ctx, q, id, d.Effect, d.Apex, d.ZoneKey)
			}
			if err != nil {
				return err
			}
		}
		return p.InvalidateZoneReads(ctx, d.ServerID, d.ZoneKey)
	})
}

type PendingZone struct {
	ServerID uuid.UUID
	ZoneID   string
}

// PendingZoneDeletions identifies grants that could outlive a zone still
// visible upstream after the sender lost its session or reply.
func (p *Pool) PendingZoneDeletions(ctx context.Context, servers []uuid.UUID) ([]PendingZone, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var zones []PendingZone
	err = q.NewSelect().TableExpr("servers s").ColumnExpr("s.id AS server_id, a.zone_id").
		Join("JOIN dns_dispatch_targets d ON d.provider_id = s.provider_id AND d.target_key = s.target_key").
		Join("JOIN audit_events a ON a.id = d.id").
		Where("s.id IN (?) AND d.deadline > ? AND d.effect IN ('delete','deleting')", bun.List(servers), p.clockMicros()).
		Scan(ctx, &zones)
	return zones, queryError("check pending zone deletions", err)
}

// Removing zone grants may outlast the request. Recheck the deadline before
// allowing the single destructive provider call.
func (p *Pool) SendDNSDeletion(ctx context.Context, d DNSDispatch) error {
	if scope := p.lockScope(ctx); scope == nil || scope.server != d.ServerID || scope.shared || p.transaction(ctx) != nil {
		return ErrInvalidLock
	}
	return p.InTransaction(ctx, func(ctx context.Context) error {
		q := p.transaction(ctx).sql
		if err := p.checkRoute(ctx, q, d.ServerID, d.EndpointID, d.RouteRevision); err != nil {
			return err
		}
		return requireDispatchChange(q.NewUpdate().Table("dns_dispatch_targets").Set("effect = 'deleting'").
			Where("id = ? AND effect = 'delete' AND deadline > ?", d.ID, p.clockMicros()).Exec(ctx))
	})
}

// FinishDNSDispatch settles the guard and audit in one attempt. On failure
// the earlier reservation and invalidations stand until normal expiry.
func (p *Pool) FinishDNSDispatch(ctx context.Context, d DNSDispatch, uncertain bool, createdKey string, finalize func(context.Context) error) (time.Time, error) {
	if scope := p.lockScope(ctx); scope == nil || scope.server != d.ServerID || !locking.MutationLockHeld(ctx) || p.transaction(ctx) != nil {
		return time.Time{}, ErrInvalidLock
	}
	var completed time.Time
	err := p.InTransaction(ctx, func(ctx context.Context) error {
		if !uncertain {
			if err := p.clearDispatch(ctx, d, createdKey); err != nil {
				return err
			}
		}
		if err := finalize(ctx); err != nil {
			return err
		}
		var err error
		completed, err = p.DatabaseTime(ctx)
		return err
	})
	if err != nil {
		return time.Time{}, err
	}
	return completed, nil
}

func (p *Pool) clearDispatch(ctx context.Context, d DNSDispatch, createdKey string) error {
	q := p.transaction(ctx).sql
	remove := q.NewDelete().Table("dns_dispatch_targets").Where("id = ?", d.ID)
	if d.Effect != CreateDispatch {
		_, err := remove.Exec(ctx)
		return queryError("clear DNS dispatch target", err)
	}
	// A sweep or newer creation can supersede this operation. Only the
	// original owner may release sibling editors or retire the reused ID.
	var prefix string
	err := remove.Returning("'zone-context:' || provider_id || ':' || target_key || ':'").Scan(ctx, &prefix)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return queryError("finish zone creation", err)
	}
	if d.previous == nil {
		d.previous = []byte{}
	}
	result, err := q.ExecContext(ctx, "UPDATE system_state SET value = ? WHERE key = ? AND value = ?", d.previous, prefix, d.ID[:])
	if err != nil {
		return queryError("release sibling edit conditions", err)
	}
	n, err := result.RowsAffected()
	if err != nil || n == 0 || createdKey == "" {
		return queryError("check creation ownership", err)
	}
	return requireDispatchChange(q.ExecContext(ctx, `INSERT INTO system_state (key,value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, prefix+createdKey, d.ID[:]))
}

func requireDispatchChange(result sql.Result, err error) error {
	if err != nil {
		return queryError("update DNS dispatch", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return queryError("update DNS dispatch", err)
	}
	if n != 1 {
		return ErrServerChanged
	}
	return nil
}

func (p *Pool) recordDispatchEndpoint(ctx context.Context, q bun.Tx, eventID, endpoint uuid.UUID) error {
	expr := "details || jsonb_build_object('endpoint_id', ?::text)"
	if p.engine == engineSQLite {
		expr = "json_set(details, '$.endpoint_id', ?)"
	}
	return requireDispatchChange(q.ExecContext(ctx, "UPDATE audit_events SET details = "+expr+" WHERE id = ? AND status = 'started'", endpoint.String(), eventID))
}
