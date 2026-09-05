package session

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type cleanupStoreFake struct {
	calls          []string
	now            time.Time
	stateErr       error
	sessionErr     error
	browserFlowErr error
	admissionErr   error
	entered        chan struct{}
}

func (s *cleanupStoreFake) DeleteExpiredLoginStates(ctx context.Context, now time.Time, limit int) (int64, error) {
	s.calls = append(s.calls, "states")
	if s.now.IsZero() {
		s.now = now
	}
	if now != s.now || limit != 256 {
		return 0, errors.New("unexpected cleanup cutoff or batch size")
	}
	if _, ok := ctx.Deadline(); !ok {
		return 0, errors.New("missing cleanup deadline")
	}
	if s.entered != nil {
		close(s.entered)
		<-ctx.Done()
		return 0, ctx.Err()
	}
	return 1, s.stateErr
}

func (s *cleanupStoreFake) DeleteExpiredSessions(_ context.Context, now time.Time, limit int) (int64, error) {
	s.calls = append(s.calls, "sessions")
	if now != s.now || limit != 256 {
		return 0, errors.New("unexpected cleanup cutoff or batch size")
	}
	return 1, s.sessionErr
}

func (s *cleanupStoreFake) DeleteUnusedBrowserFlows(_ context.Context, updatedBefore, now time.Time, limit int) (int64, error) {
	s.calls = append(s.calls, "browser-flows")
	if now != s.now || !updatedBefore.Equal(now.Add(-48*time.Hour)) || limit != 256 {
		return 0, errors.New("unexpected browser-flow cleanup cutoff or batch size")
	}
	return 1, s.browserFlowErr
}

func (s *cleanupStoreFake) DeleteExpiredAdmissionBuckets(_ context.Context, limit int) (int64, error) {
	s.calls = append(s.calls, "admission")
	if limit != 256 {
		return 0, errors.New("unexpected admission cleanup limit")
	}
	return 1, s.admissionErr
}

func TestCleanupBoundsBothTablesAndContinuesAfterOneFailure(t *testing.T) {
	now := time.Date(2026, 10, 17, 0, 0, 0, 0, time.UTC)
	stateErr, sessionErr := errors.New("state cleanup failed"), errors.New("session cleanup failed")
	browserFlowErr, admissionErr := errors.New("browser flow cleanup failed"), errors.New("admission cleanup failed")
	store := &cleanupStoreFake{now: now, stateErr: stateErr, sessionErr: sessionErr, browserFlowErr: browserFlowErr, admissionErr: admissionErr}
	cleanup, err := NewCleanup(store)
	if err != nil {
		t.Fatal(err)
	}
	err = cleanup.checkOnce(t.Context(), now)
	if !errors.Is(err, stateErr) || !errors.Is(err, sessionErr) || !errors.Is(err, browserFlowErr) || !errors.Is(err, admissionErr) || len(store.calls) != 4 || store.calls[0] != "states" || store.calls[1] != "sessions" || store.calls[2] != "browser-flows" || store.calls[3] != "admission" {
		t.Fatalf("cleanup did not independently attempt all bounded batches: %v", err)
	}
}

func TestCleanupShutdownCancelsAndJoinsInFlightWork(t *testing.T) {
	store := &cleanupStoreFake{entered: make(chan struct{})}
	cleanup, err := NewCleanup(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := cleanup.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := cleanup.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-store.entered:
	case <-time.After(time.Second):
		t.Fatal("cleanup did not start its first bounded pass")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var group sync.WaitGroup
	for range 2 {
		group.Go(func() {
			if err := cleanup.Close(ctx); err != nil {
				t.Errorf("cleanup close: %v", err)
			}
		})
	}
	group.Wait()
	if len(store.calls) != 4 {
		t.Fatal("cleanup shutdown did not join its worker")
	}
}
