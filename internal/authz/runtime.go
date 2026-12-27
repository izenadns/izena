// Package authz owns the embedded authorization engine and its relationship model.
package authz

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
)

type storageEngine struct {
	open             func(*Runtime, context.Context) (*RelationshipAdapter, error)
	synchronousClose bool
}

// Runtime combines the embedded OpenFGA storage, durable model bootstrap and
// project-owned relationship adapter into one application component.
type Runtime struct {
	pool           *db.Pool
	location       connection.Location
	storage        storageEngine
	startupTimeout time.Duration

	startMu  sync.Mutex
	running  atomic.Pointer[RelationshipAdapter]
	activity RelationshipPrincipalActivity
}

func NewRuntime(pool *db.Pool, databaseURL string, startupTimeout time.Duration, activity RelationshipPrincipalActivity) (*Runtime, error) {
	if pool == nil || startupTimeout <= 0 || activity == nil {
		return nil, ErrBootstrap
	}
	location, err := connection.ParseURL(databaseURL)
	if err != nil {
		return nil, ErrInvalidDatabaseURL
	}
	storage, ok := storageEngines[location.Engine]
	if !ok {
		return nil, ErrInvalidDatabaseURL
	}
	return &Runtime{pool: pool, location: location, storage: storage, startupTimeout: startupTimeout, activity: activity}, nil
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
		adapter, err := r.storage.open(r, lockContext)
		if err != nil {
			return err
		}
		adapter.modelState, err = bootstrap(lockContext, adapter, r.pool)
		if err = errors.Join(err, lockContext.Err()); err != nil {
			adapter.server.Close()
			return err
		}
		adapter.activity = r.activity
		r.running.Store(adapter)
		return nil
	})
}

func (r *Runtime) Close(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.startMu.Lock()
	defer r.startMu.Unlock()
	if current := r.running.Swap(nil); current != nil {
		// Local storage must close before the pool releases its directory lock.
		if r.storage.synchronousClose {
			current.server.Close()
			return nil
		}
		// OpenFGA may wait for a borrowed connection without a context.
		done := make(chan struct{})
		go func() { current.server.Close(); close(done) }()
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (r *Runtime) Ready(ctx context.Context) bool {
	current, err := r.Adapter()
	if err != nil {
		return false
	}
	// OpenFGA 1.23 writes its PostgreSQL version cache on every probe.
	select {
	case current.probe <- struct{}{}:
		defer func() { <-current.probe }()
	case <-ctx.Done():
		return false
	}
	if ctx.Err() != nil {
		return false
	}
	ready, err := current.server.IsReady(ctx)
	return ready && err == nil && ctx.Err() == nil
}

func (r *Runtime) Adapter() (*RelationshipAdapter, error) {
	if r != nil {
		if current := r.running.Load(); current != nil {
			return current, nil
		}
	}
	return nil, ErrAuthorizationStore
}
