package session

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

// CleanupStore owns Izena's expired authentication metadata, never Dex tables.
type CleanupStore interface {
	DeleteExpiredLoginStates(context.Context, time.Time, int) (int64, error)
	DeleteExpiredSessions(context.Context, time.Time, int) (int64, error)
	DeleteUnusedBrowserFlows(context.Context, time.Time, time.Time, int) (int64, error)
	DeleteExpiredAdmissionBuckets(context.Context, int) (int64, error)
}

var ErrInvalidCleanup = errors.New("invalid authentication cleanup worker")

type Cleanup struct {
	store  CleanupStore
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

func NewCleanup(store CleanupStore) (*Cleanup, error) {
	if store == nil {
		return nil, ErrInvalidCleanup
	}
	return &Cleanup{store: store}, nil
}

func (c *Cleanup) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cancel != nil {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	c.cancel, c.done = cancel, done
	go func() {
		defer close(done)
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			if err := c.checkOnce(ctx, time.Now().UTC()); err != nil && ctx.Err() == nil {
				slog.Default().Warn("expired authentication data cleanup failed")
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return nil
}

func (c *Cleanup) checkOnce(ctx context.Context, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, stateErr := c.store.DeleteExpiredLoginStates(ctx, now, 256)
	_, sessionErr := c.store.DeleteExpiredSessions(ctx, now, 256)
	_, browserFlowErr := c.store.DeleteUnusedBrowserFlows(ctx, now.Add(-48*time.Hour), now, 256)
	_, admissionErr := c.store.DeleteExpiredAdmissionBuckets(ctx, 256)
	return errors.Join(stateErr, sessionErr, browserFlowErr, admissionErr)
}

func (c *Cleanup) Close(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	cancel, done := c.cancel, c.done
	c.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	select {
	case <-done:
		c.mu.Lock()
		if c.done == done {
			c.cancel, c.done = nil, nil
		}
		c.mu.Unlock()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
