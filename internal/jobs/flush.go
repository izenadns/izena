package jobs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/riverqueue/river"
)

const flushInterval = 500 * time.Millisecond

type flushKey struct {
	ServerID uuid.UUID `json:"server_id" river:"unique"`
	Revision int64     `json:"revision" river:"unique"`
	Scope    string    `json:"scope" river:"unique"`
	End      int64     `json:"end" river:"unique"`
}

type flushArgs struct {
	Key        flushKey `json:"key"`
	Nonce      []byte   `json:"nonce"`
	Ciphertext []byte   `json:"ciphertext"`
}

func (flushArgs) Kind() string { return "izena_flush_v1" }

type flushScope struct {
	Provider string
	Apex     string
}

func (scope flushScope) seal(key secrets.MasterKey, id uuid.UUID, revision int64, completed time.Time) (flushArgs, error) {
	raw, err := json.Marshal(scope)
	if err != nil {
		return flushArgs{}, err
	}
	digest, err := key.KeyedDigest("zone-cache-scope-v1", raw)
	if err != nil {
		return flushArgs{}, err
	}
	k := flushKey{
		ServerID: id, Revision: revision, Scope: base64.RawURLEncoding.EncodeToString(digest),
		End: completed.Truncate(flushInterval).Add(flushInterval).UnixMicro(),
	}
	sealed, err := key.Encrypt(raw, k.binding())
	return flushArgs{Key: k, Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext}, err
}

func (k flushKey) binding() []byte {
	return fmt.Appendf(nil, "izena:flush:v1:%s:%d:%s:%d", k.ServerID, k.Revision, k.Scope, k.End)
}

func (a flushArgs) open(key secrets.MasterKey) (flushScope, error) {
	var scope flushScope
	raw, err := key.Decrypt(secrets.Envelope{Version: secrets.CurrentEnvelopeVersion, Nonce: a.Nonce, Ciphertext: a.Ciphertext}, a.Key.binding())
	if err != nil || json.Unmarshal(raw, &scope) != nil || scope.Provider == "" || scope.Apex == "" {
		return flushScope{}, errWork
	}
	return scope, nil
}

// Cover in-flight and accepted submissions for the current interval. River
// handles earlier intervals and duplicates across processes.
type flushWindows struct {
	mu   sync.Mutex
	end  int64
	keys map[flushKey]struct{}
}

func (f *flushWindows) claim(k flushKey) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if k.End < f.end {
		return true
	}
	if k.End > f.end {
		f.end = k.End
		f.keys = make(map[flushKey]struct{})
	}
	if _, seen := f.keys[k]; seen {
		return false
	}
	f.keys[k] = struct{}{}
	return true
}

func (f *flushWindows) release(k flushKey) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.keys, k)
}

// EnqueueFlush runs after the DNS lock is released.
func (w *Queue) EnqueueFlush(ctx context.Context, provider string, serverID uuid.UUID, revision int64, apex string, completedAt time.Time) {
	if completedAt.IsZero() || apex == "" || provider == "" || serverID == uuid.Nil {
		return
	}
	args, err := (flushScope{Provider: provider, Apex: apex}).seal(w.key, serverID, revision, completedAt)
	if err != nil {
		slog.WarnContext(ctx, "cannot seal DNS cache maintenance", "server_id", serverID)
		return
	}
	if !w.flushes.claim(args.Key) {
		return
	}
	submit, cancel := context.WithTimeout(ctx, flushInterval)
	defer cancel()
	ok, err := w.SubmitCacheMaintenance(submit, queueName("flush", provider), args)
	if err != nil || !ok {
		w.flushes.release(args.Key)
		slog.WarnContext(ctx, "DNS cache maintenance dropped", "server_id", serverID, "queue_full", err == nil)
	}
}

type flushService interface {
	FlushMembers(ctx context.Context, id uuid.UUID, revision int64) ([]uuid.UUID, error)
	FlushMember(ctx context.Context, id, member uuid.UUID, revision int64, apex string) error
}

type flushWorker struct {
	river.WorkerDefaults[flushArgs]
	pool          *db.Pool
	key           secrets.MasterKey
	servers       flushService
	actionTimeout time.Duration
}

func (w *flushWorker) Timeout(*river.Job[flushArgs]) time.Duration {
	return flushInterval + w.actionTimeout
}

// Use database time for both boundaries. Return each connection to the pool
// before waiting. Anchor the local deadline before the final clock query so
// its round trip can never extend the fixed budget.
func (w *flushWorker) deadline(ctx context.Context, end time.Time) (time.Time, error) {
	for {
		start := time.Now()
		now, err := w.pool.DatabaseTime(ctx)
		if err != nil {
			return time.Time{}, err
		}
		wait := end.Sub(now)
		if wait <= 0 {
			return start.Add(wait + w.actionTimeout), nil
		}
		if wait > flushInterval {
			return time.Time{}, errWork
		}
		select {
		case <-ctx.Done():
			return time.Time{}, ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (w *flushWorker) Work(ctx context.Context, job *river.Job[flushArgs]) (err error) {
	defer sanitizeFailure(&err, errWork)
	scope, err := job.Args.open(w.key)
	if err != nil || job.Queue != queueName("flush", scope.Provider) {
		return errWork
	}
	k := job.Args.Key
	deadline, err := w.deadline(ctx, time.UnixMicro(k.End))
	if err != nil {
		return err
	}
	if time.Until(deadline) <= 0 {
		slog.WarnContext(ctx, "DNS cache maintenance expired", "server_id", k.ServerID)
		return nil
	}
	ctx, cancel := context.WithDeadline(requestcontext.WithBackgroundWork(ctx), deadline)
	defer cancel()
	members, err := w.servers.FlushMembers(ctx, k.ServerID, k.Revision)
	if err != nil || len(members) < 2 {
		return err
	}
	for i, member := range members {
		if err := ctx.Err(); err != nil {
			return err
		}
		share, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(members)-i))
		err := w.servers.FlushMember(share, k.ServerID, member, k.Revision, scope.Apex)
		stop()
		if err != nil {
			slog.WarnContext(ctx, "DNS cache invalidation skipped or failed", "server_id", k.ServerID, "endpoint_id", member)
		}
	}
	return nil
}
