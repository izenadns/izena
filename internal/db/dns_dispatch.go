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

var ErrDispatchBusy = errors.New("DNS write in progress")

type DispatchKind string

const (
	InventoryDispatch   DispatchKind = "inventory"
	MaintenanceDispatch DispatchKind = "maintenance"
	DeleteDispatch      DispatchKind = "delete"
)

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

// Pause affected reads across aliases before sending the provider request.
func (p *Pool) BeginDNSDispatch(ctx context.Context, eventID, serverID uuid.UUID, kind DispatchKind, zoneKey string) error {
	scope := p.lockScope(ctx)
	if scope == nil || !locking.MutationLockHeld(ctx) || p.transaction(ctx) != nil ||
		scope.shared && (scope.server != serverID || kind == DeleteDispatch) {
		return ErrInvalidLock
	}
	end, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil {
		return ErrServerChanged
	}
	return p.cacheWrite(ctx, func(ctx context.Context, q bun.Tx) error {
		now, err := p.DatabaseTime(ctx)
		if err != nil {
			return err
		}
		deadline := now.Add(time.Until(end)).UnixMicro()
		if deadline <= now.UnixMicro() {
			return ErrServerChanged
		}
		if err := p.InvalidateZoneReads(ctx, serverID, zoneKey); err != nil {
			return err
		}
		// Record the target, independent of any registration. A later edit
		// may supersede the work marker before this provider call finishes.
		err = requireDispatchChange(q.ExecContext(ctx, `INSERT INTO dns_dispatch_targets (id, provider_id, target_key, deadline, zone_key)
			SELECT a.id, s.provider_id, s.target_key, ?, ? FROM servers s
			JOIN audit_events a ON a.server_id = s.id AND a.environment_id = s.environment_id
			WHERE s.id = ? AND s.target_key <> '' AND a.id = ? AND a.status = 'started'`, deadline, zoneKey, serverID, eventID))
		if err != nil {
			return err
		}
		if kind == MaintenanceDispatch {
			return nil
		}
		ids := q.NewSelect().TableExpr("servers s").Column("s.id").
			Join("JOIN dns_dispatch_targets d ON d.provider_id = s.provider_id AND d.target_key = s.target_key").
			Where("d.id = ?", eventID)
		pause := q.NewUpdate().Model((*serverWork)(nil)).
			Set("generation = generation + CASE WHEN mutation_id IS NULL THEN 0 ELSE 1 END").
			Set("due_at = CASE WHEN mutation_id IS NULL THEN due_at ELSE 0 END").
			Set("mutation_id = ?, running = FALSE, job_id = 0, lease_until = ?", eventID, deadline).
			Where("kind = ? AND server_id IN (?)", InventoryWork, ids)
		// Record edits preserve the catalog and signing posture. A wider
		// change hides them until that write is rejected or a new census
		// publishes. A later rejection cannot undo an earlier invalidation.
		if zoneKey == "" {
			pause.Set("report_hidden_by = COALESCE(report_hidden_by, ?)", eventID)
		}
		result, err := pause.Exec(ctx)
		if err != nil {
			return queryError("pause inventory during DNS write", err)
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return ErrServerChanged
		}
		return nil
	})
}

type PendingZone struct {
	ServerID uuid.UUID
	ZoneID   string
}

// PendingZoneDeletions identifies grants that could outlive a zone still
// visible upstream after the deleting request lost its session or reply.
func (p *Pool) PendingZoneDeletions(ctx context.Context, servers []uuid.UUID) ([]PendingZone, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var zones []PendingZone
	err = q.NewSelect().TableExpr("servers s").ColumnExpr("s.id AS server_id, a.zone_id").
		Join("JOIN dns_dispatch_targets d ON d.provider_id = s.provider_id AND d.target_key = s.target_key").
		Join("JOIN audit_events a ON a.id = d.id").
		Where("s.id IN (?) AND d.deadline > ? AND a.action = 'zone.delete'", bun.List(servers), p.clockMicros()).
		Scan(ctx, &zones)
	return zones, queryError("check pending zone deletions", err)
}

// Removing zone grants may outlast the request. Recheck the deadline before
// allowing the single destructive provider call.
func (p *Pool) SendDNSDeletion(ctx context.Context, id uuid.UUID) error {
	if scope := p.lockScope(ctx); scope == nil || scope.shared || p.transaction(ctx) != nil {
		return ErrInvalidLock
	}
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	live, err := q.NewSelect().Table("dns_dispatch_targets").Where("id = ? AND deadline > ?", id, p.clockMicros()).Exists(ctx)
	if err != nil {
		return queryError("check pending zone deletion", err)
	}
	if !live {
		return ErrServerChanged
	}
	return nil
}

type DispatchOutcome int

const (
	DispatchUncertain DispatchOutcome = iota
	DispatchApplied
	DispatchRejected
)

// A definite rejection can reuse the previous counts. Success and uncertainty
// both require a fresh provider read. Never resubmit the write.
func (p *Pool) FinishDNSDispatch(ctx context.Context, id uuid.UUID, outcome DispatchOutcome, finalize func(context.Context) error) error {
	if !locking.MutationLockHeld(ctx) {
		return ErrInvalidLock
	}
	return p.InTransaction(ctx, func(ctx context.Context) error {
		if outcome != DispatchUncertain {
			if _, err := p.transaction(ctx).sql.NewDelete().Table("dns_dispatch_targets").Where("id = ?", id).Exec(ctx); err != nil {
				return queryError("clear DNS dispatch target", err)
			}
		}
		if err := p.resumeInventory(ctx, id, outcome != DispatchRejected); err != nil {
			return err
		}
		return finalize(ctx)
	})
}

func (p *Pool) resumeInventory(ctx context.Context, id uuid.UUID, refresh bool) error {
	q := p.transaction(ctx).sql
	if !refresh {
		_, err := q.NewUpdate().Model((*serverWork)(nil)).
			Set("report_hidden_by = NULLIF(report_hidden_by, mutation_id)").
			Set("mutation_id = NULL, lease_until = 0").Where("mutation_id = ?", id).Exec(ctx)
		return queryError("resume DNS inventory", err)
	}
	return p.invalidateInventory(ctx, q.NewUpdate().Model((*serverWork)(nil)).Where("mutation_id = ?", id))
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
