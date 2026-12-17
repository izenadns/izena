package census

import (
	"context"
	"log/slog"
	"maps"
	"slices"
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

type metricReports struct {
	byJob          map[int64]metricReport
	zones, records int
}

type metricReport struct {
	binding       string
	version       uint8
	nonce         string
	pendingLabels bool
	data          reportData
}

// Only the publisher goroutine reuses decoded reports. Observable metric
// callbacks see an immutable view and overview requests always go through SQL.
type Publisher struct {
	reports   *Reports
	cache     metricReports
	owner     uuid.UUID
	epoch     int64
	current   atomic.Pointer[published]
	cancel    context.CancelFunc
	done      chan struct{}
	audit     []db.AuditEventCount
	auditAt   time.Time
	nextAudit time.Time
}

func NewPublisher(reports *Reports) *Publisher {
	return &Publisher{reports: reports, owner: uuid.New()}
}

func (p *Publisher) Start(ctx context.Context) error {
	if !p.reports.labels {
		return nil
	}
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
			return p.reports.pool.ReleasePublisherLease(ctx, p.owner, p.epoch)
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
	epoch, err := p.reports.pool.TakePublisherLease(ctx, p.owner, p.epoch)
	if err != nil || epoch == 0 {
		p.current.Store(nil)
		p.cache = metricReports{}
		p.epoch = 0
		p.audit, p.auditAt, p.nextAudit = nil, time.Time{}, time.Time{}
		if err != nil && ctx.Err() == nil {
			slog.Default().Warn("census publisher lease unavailable")
		}
		return
	}
	if epoch != p.epoch {
		p.cache = metricReports{}
	}
	p.epoch = epoch
	rows, err := p.reports.pool.ReadMetricCensus(ctx, slices.Collect(maps.Keys(p.cache.byJob)))
	if err != nil {
		slog.Default().Warn("metric census unavailable")
		return
	}
	view, names := p.reports.project(ctx, rows, nil, &p.cache)
	view.PublisherEpoch = epoch
	if !rows.Now.Before(p.nextAudit) {
		p.nextAudit = rows.Now.Add(DefaultInterval)
		audit, stop := context.WithTimeout(ctx, publishInterval/2)
		counts, err := p.reports.pool.CountAuditEvents(audit)
		stop()
		if err == nil {
			p.audit, p.auditAt = counts, rows.Now
		} else {
			slog.Default().Warn("audit metric counts unavailable")
		}
	}
	if rows.Now.Sub(p.auditAt) < 2*DefaultInterval {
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
