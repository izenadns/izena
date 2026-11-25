package authz

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/izenadns/izena/internal/db/connection"

	"github.com/izenadns/izena/internal/db"
)

// Runtime combines the embedded OpenFGA storage, durable model bootstrap and
// project-owned relationship adapter into one application component.
type Runtime struct {
	pool           *db.Pool
	openStorage    func(context.Context) (*RelationshipAdapter, error)
	startupTimeout time.Duration

	startMu  sync.Mutex
	running  atomic.Pointer[RelationshipAdapter]
	activity RelationshipPrincipalActivity
}

func NewRuntime(pool *db.Pool, databaseURL string, startupTimeout time.Duration, activity RelationshipPrincipalActivity) (*Runtime, error) {
	if pool == nil || databaseURL == "" || activity == nil {
		return nil, ErrBootstrap
	}
	location, err := connection.ParseURL(databaseURL)
	if err != nil || location.Engine == connection.PostgreSQL && location.PostgresURL.Host == "" {
		return nil, ErrInvalidDatabaseURL
	}
	open := func(ctx context.Context) (*RelationshipAdapter, error) {
		if location.Engine == connection.PostgreSQL {
			return openPostgresStorage(ctx, databaseURLWithSchema(*location.PostgresURL), startupTimeout)
		}
		return openSQLiteStorage(ctx, location.Directory)
	}
	return &Runtime{pool: pool, openStorage: open, startupTimeout: startupTimeout, activity: activity}, nil
}

func (r *Runtime) Start(ctx context.Context) error {
	if r == nil || r.pool == nil {
		return ErrBootstrap
	}
	r.startMu.Lock()
	defer r.startMu.Unlock()
	if r.running.Load() != nil {
		return nil
	}
	startupContext, cancel := context.WithTimeout(ctx, r.startupTimeout)
	defer cancel()
	return r.pool.Lock(startupContext, func(lockContext context.Context) error {
		adapter, err := r.openStorage(lockContext)
		if err != nil {
			return err
		}
		adapter.modelState, err = bootstrap(lockContext, adapter, r.pool)
		if err != nil {
			adapter.server.Close()
			return err
		}
		adapter.activity = r.activity
		r.running.Store(adapter)
		return nil
	})
}

func (r *Runtime) Close(context.Context) error {
	if r == nil {
		return nil
	}
	r.startMu.Lock()
	defer r.startMu.Unlock()
	if current := r.running.Swap(nil); current != nil {
		current.server.Close()
	}
	return nil
}

func (r *Runtime) Ready(ctx context.Context) bool {
	current, err := r.Adapter()
	if err != nil {
		return false
	}
	ready, _ := current.server.IsReady(ctx)
	return ready
}

func (r *Runtime) Adapter() (*RelationshipAdapter, error) {
	if r != nil {
		if current := r.running.Load(); current != nil {
			return current, nil
		}
	}
	return nil, ErrAuthorizationStore
}
