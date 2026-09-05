package admission

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/secrets"
)

type memoryAdmission struct {
	attempts map[string]int
	failure  error
	calls    int
}

func (s *memoryAdmission) TakeAuthenticationAdmission(ctx context.Context, bucket []byte, maximum int) (bool, time.Duration, error) {
	s.calls++
	if _, ok := ctx.Deadline(); !ok {
		return false, 0, errors.New("unbounded admission lookup")
	}
	if s.failure != nil {
		return false, 0, s.failure
	}
	s.attempts[string(bucket)]++
	return s.attempts[string(bucket)] <= maximum, 12 * time.Second, nil
}

func newAdmissionFixture(t *testing.T) (*Limiter, *Limiter, *memoryAdmission) {
	t.Helper()
	key, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryAdmission{attempts: map[string]int{}}
	first, err := NewLimiter(store, key)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewLimiter(store, key)
	if err != nil {
		t.Fatal(err)
	}
	return first, second, store
}

func TestAdmissionSharesAddressLimitsAndKeepsCategoriesIndependent(t *testing.T) {
	first, second, _ := newAdmissionFixture(t)
	for index := range 10 {
		limiter := first
		if index%2 == 1 {
			limiter = second
		}
		release, _, err := limiter.Acquire(t.Context(), Credentials, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		release()
		release() // caller cleanup remains idempotent
	}
	if release, retry, err := second.Acquire(t.Context(), Credentials, "192.0.2.1"); !errors.Is(err, ErrLimited) || release != nil || retry != 12*time.Second {
		t.Fatal("replica or retry header bypassed the shared address limit")
	}
	release, _, err := first.Acquire(t.Context(), Login, "192.0.2.1")
	if err != nil {
		t.Fatal("credential limit incorrectly blocks the login category")
	}
	release()
}

func TestAdmissionCapsDistributedAttemptsBeforeCreatingAddressBuckets(t *testing.T) {
	first, second, store := newAdmissionFixture(t)
	for index := range 120 {
		limiter := first
		if index%2 == 1 {
			limiter = second
		}
		release, _, err := limiter.Acquire(t.Context(), Credentials, time.Unix(int64(index), 0).String())
		if err != nil {
			t.Fatal(err)
		}
		release()
	}
	before := len(store.attempts)
	if _, _, err := second.Acquire(t.Context(), Credentials, "new-address"); !errors.Is(err, ErrLimited) || len(store.attempts) != before {
		t.Fatal("distributed requests bypassed the global bound or allocated a rejected address")
	}
	calls := store.calls
	for range 100 {
		if _, _, err := second.Acquire(t.Context(), Credentials, "another-address"); !errors.Is(err, ErrLimited) {
			t.Fatal("cached aggregate denial permitted credential work")
		}
	}
	if store.calls != calls {
		t.Fatal("aggregate denial flood continued hitting the database")
	}
}

func TestAdmissionRechecksSharedStateAfterNegativeCacheExpiry(t *testing.T) {
	limiter, _, store := newAdmissionFixture(t)
	now := time.Date(2026, 10, 17, 0, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }
	until := now.Add(12 * time.Second)
	limiter.deniedUntil[Credentials].Store(&until)
	if _, _, err := limiter.Acquire(t.Context(), Credentials, "192.0.2.1"); !errors.Is(err, ErrLimited) || store.calls != 0 {
		t.Fatal("valid negative cache was ignored")
	}
	now = now.Add(13 * time.Second)
	release, _, err := limiter.Acquire(t.Context(), Credentials, "192.0.2.1")
	if err != nil || store.calls != 2 {
		t.Fatal("expired negative cache did not recheck both shared budgets")
	}
	release()
}

func TestAdmissionFailsClosedAndReleasesCapacityAfterFailure(t *testing.T) {
	limiter, _, store := newAdmissionFixture(t)
	store.failure = errors.New("private dependency details")
	for range 20 {
		if _, _, err := limiter.Acquire(t.Context(), Login, "192.0.2.1"); !errors.Is(err, ErrUnavailable) || err.Error() != ErrUnavailable.Error() {
			t.Fatal("failed admission leaked dependency details or retained a slot")
		}
	}
	store.failure = nil
	var held []func()
	for range 8 {
		release, _, err := limiter.Acquire(t.Context(), Login, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, release)
	}
	before := store.calls
	if _, _, err := limiter.Acquire(t.Context(), Login, "192.0.2.1"); !errors.Is(err, ErrLimited) || store.calls != before {
		t.Fatal("saturated local admission queued work or reached PostgreSQL")
	}
	for _, release := range held {
		release()
	}
	release, _, err := limiter.Acquire(t.Context(), Login, "192.0.2.1")
	if err != nil {
		t.Fatal("released local capacity did not recover")
	}
	release()
}

func TestAdmissionDiagnosticsNeverExposePrivateKeyState(t *testing.T) {
	limiter, _, _ := newAdmissionFixture(t)
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if fmt.Sprintf(format, limiter) != "authentication admission" || fmt.Sprintf(format, *limiter) != "authentication admission" {
			t.Fatal("admission diagnostic exposed internal state")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := limiter.Acquire(ctx, Login, "192.0.2.1"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("canceled authentication admission was accepted")
	}
}
