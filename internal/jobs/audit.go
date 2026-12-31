package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/riverqueue/river"

	"github.com/izenadns/izena/internal/db"
)

const auditQueue = "izena_audit_cleanup_v1"

var errAuditCleanup = errors.New("audit cleanup failed")

type auditArgs struct{}

func (auditArgs) Kind() string { return auditQueue }

type auditWorker struct {
	river.WorkerDefaults[auditArgs]
	pool      *db.Pool
	queue     *db.JobQueue
	retention time.Duration
}

func (w *auditWorker) Work(ctx context.Context, _ *river.Job[auditArgs]) (err error) {
	defer sanitizeFailure(&err, errAuditCleanup)
	return w.pool.CleanupAuditEvents(ctx, w.retention, func(ctx context.Context) error {
		_, err := w.queue.Insert(ctx, auditArgs{}, river.InsertOpts{Queue: auditQueue, MaxAttempts: 1})
		return err
	})
}
