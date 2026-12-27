package census

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/db"
)

const (
	publishInterval = 5 * time.Second
	viewLifetime    = 10 * time.Second
)

type published struct {
	view  Snapshot
	until time.Time
}

// InventorySource attaches the installation-specific snapshot reader.
type InventorySource interface{ configurePublisher(*Publisher) }

// Observable metric callbacks see an immutable view. Overview requests read SQL directly.
type Publisher struct {
	pool      *db.Pool
	read      func(context.Context) (Snapshot, map[uuid.UUID]string, error)
	reset     func()
	owner     uuid.UUID
	epoch     int64
	current   atomic.Pointer[published]
	cancel    context.CancelFunc
	done      chan struct{}
	audit     []db.AuditEventCount
	auditAt   time.Time
	nextAudit time.Time
}

func NewPublisher(pool *db.Pool, sources ...InventorySource) *Publisher {
	p := &Publisher{pool: pool, owner: uuid.New()}
	p.read = func(ctx context.Context) (Snapshot, map[uuid.UUID]string, error) {
		return activityView(ctx, pool, uuid.Nil, nil, 0)
	}
	for _, source := range sources {
		source.configurePublisher(p)
	}
	return p
}

func (p *Publisher) Start(ctx context.Context) error {
	ctx, p.cancel = context.WithCancel(ctx)
	p.done = make(chan struct{})
	go func() {
		defer close(p.done)
		defer p.current.Store(nil)
		ticker := time.NewTicker(publishInterval)
		defer ticker.Stop()
		for {
			p.refresh(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return nil
}

func (p *Publisher) Close(ctx context.Context) error {
	if p.cancel == nil {
		return nil
	}
	p.cancel()
	select {
	case <-p.done:
		if p.epoch != 0 {
			return p.pool.ReleasePublisherLease(ctx, p.owner, p.epoch)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Publisher) Snapshot() (Snapshot, bool) {
	current := p.current.Load()
	if current == nil || !time.Now().Before(current.until) {
		return Snapshot{}, false
	}
	return current.view, true
}

func (p *Publisher) refresh(ctx context.Context) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, viewLifetime)
	defer cancel()
	epoch, err := p.pool.TakePublisherLease(ctx, p.owner, p.epoch)
	if p.reset != nil && (err != nil || epoch != p.epoch) {
		p.reset()
	}
	if err != nil || epoch == 0 {
		p.current.Store(nil)
		p.epoch = 0
		p.audit, p.auditAt, p.nextAudit = nil, time.Time{}, time.Time{}
		if err != nil && ctx.Err() == nil {
			slog.Default().Warn("census publisher lease unavailable")
		}
		return
	}
	p.epoch = epoch
	view, names, err := p.read(ctx)
	if err != nil {
		slog.Default().Warn("metric census unavailable")
		return
	}
	view.PublisherEpoch = epoch
	if !view.AsOf.Before(p.nextAudit) {
		p.nextAudit = view.AsOf.Add(DefaultInterval)
		audit, stop := context.WithTimeout(ctx, publishInterval/2)
		counts, err := p.pool.CountAuditEvents(audit)
		stop()
		if err == nil {
			p.audit, p.auditAt = counts, view.AsOf
		} else {
			slog.Default().Warn("audit metric counts unavailable")
		}
	}
	if view.AsOf.Sub(p.auditAt) < 2*DefaultInterval {
		view.Audit = compactAuditCounts(p.audit, names)
		view.AuditAsOf = p.auditAt
	}
	// Use a monotonic deadline from before the database round trip. A slow
	// refresh may only shorten the safe life of the view.
	until := started.Add(min(viewLifetime, db.PublisherLease))
	if ctx.Err() == nil && time.Now().Before(until) {
		p.current.Store(&published{view: view, until: until})
	}
}
