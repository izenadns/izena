package authz

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/locking"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

// Runtime combines the embedded OpenFGA storage, durable model bootstrap and
// project-owned relationship adapter into one application component.
type Runtime struct {
	pool           *db.Pool
	openStorage    func(startup, runtime context.Context) (*Storage, error)
	startupTimeout time.Duration

	startMu  sync.Mutex
	mu       sync.RWMutex
	storage  *Storage
	adapter  *RelationshipAdapter
	activity RelationshipPrincipalActivity
}

func NewRuntime(pool *db.Pool, databaseURL string, startupTimeout time.Duration, activity RelationshipPrincipalActivity) (*Runtime, error) {
	if pool == nil || databaseURL == "" || activity == nil {
		return nil, ErrBootstrap
	}
	location, err := connection.ParseURL(databaseURL)
	if err != nil {
		return nil, ErrInvalidDatabaseURL
	}
	var open func(context.Context, context.Context) (*Storage, error)
	switch location.Engine {
	case connection.PostgreSQL:
		open = func(ctx, runtime context.Context) (*Storage, error) {
			return openPostgresStorage(ctx, runtime, databaseURL, startupTimeout)
		}
	case connection.SQLite:
		open = func(ctx, runtime context.Context) (*Storage, error) {
			return openSQLiteStorage(ctx, runtime, location.Directory)
		}
	}
	return &Runtime{pool: pool, openStorage: open, startupTimeout: startupTimeout, activity: activity}, nil
}

func (r *Runtime) Start(ctx context.Context) error {
	if r == nil || r.pool == nil {
		return ErrBootstrap
	}
	r.startMu.Lock()
	defer r.startMu.Unlock()
	r.mu.RLock()
	ready := r.adapter != nil
	r.mu.RUnlock()
	if ready {
		return nil
	}
	startupContext, cancel := context.WithTimeout(ctx, r.startupTimeout)
	defer cancel()
	return r.pool.WithLock(startupContext, locking.MembershipMutationLockKey, func(lockContext context.Context) error {
		// Keep the server's long-lived background context separate from the
		// bounded migration/lock context.
		storage, err := r.openStorage(lockContext, ctx)
		if err != nil {
			return err
		}
		model, err := bootstrap(lockContext, storage, r.pool)
		if err != nil {
			storage.close()
			return err
		}
		adapter, err := NewRelationshipAdapter(storage, model, r.activity, r.serverEnvironment, r.environmentExists)
		if err != nil {
			storage.close()
			return err
		}
		r.mu.Lock()
		r.storage = storage
		r.adapter = adapter
		r.mu.Unlock()
		return nil
	})
}

func (r *Runtime) Close(context.Context) error {
	if r == nil {
		return nil
	}
	r.startMu.Lock()
	defer r.startMu.Unlock()
	r.mu.Lock()
	storage := r.storage
	r.storage = nil
	r.adapter = nil
	r.mu.Unlock()
	if storage == nil {
		return nil
	}
	storage.close()
	return nil
}

func (r *Runtime) Ready(ctx context.Context) (bool, error) {
	if r == nil {
		return false, ErrAuthorizationStore
	}
	r.mu.RLock()
	storage := r.storage
	r.mu.RUnlock()
	if storage == nil {
		return false, ErrAuthorizationStore
	}
	return storage.Ready(ctx)
}

func (r *Runtime) Adapter() (*RelationshipAdapter, error) {
	if r == nil {
		return nil, ErrAuthorizationStore
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.adapter == nil {
		return nil, ErrAuthorizationStore
	}
	return r.adapter, nil
}

var _ interface {
	Start(context.Context) error
	Close(context.Context) error
} = (*Runtime)(nil)

func (r *Runtime) serverEnvironment(ctx context.Context, serverID string) (string, error) {
	id, err := uuid.Parse(serverID)
	if err != nil || id == uuid.Nil || id.String() != serverID {
		return "", ErrInvalidResource
	}
	environment, err := r.pool.ServerEnvironment(ctx, id)
	if errors.Is(err, db.ErrServerNotFound) {
		return "", nil
	}
	if err != nil {
		return "", dependencyError(err)
	}
	return environment.String(), nil
}

func (r *Runtime) environmentExists(ctx context.Context, environmentID string) (bool, error) {
	id, err := uuid.Parse(environmentID)
	if err != nil || id == uuid.Nil || id.String() != environmentID {
		return false, ErrInvalidResource
	}
	_, err = r.pool.EnvironmentByID(ctx, id)
	if errors.Is(err, db.ErrEnvironmentNotFound) {
		return false, nil
	}
	if err != nil {
		return false, dependencyError(err)
	}
	return true, nil
}
