// Package admission bounds unauthenticated work before it reaches Dex. It
// does not authenticate identities or decide resource permissions.
package admission

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/izenadns/izena/internal/secrets"
)

type Kind uint8

const (
	Login Kind = iota + 1
	Credentials
)

var (
	ErrLimited     = errors.New("authentication request limit reached")
	ErrUnavailable = errors.New("authentication admission unavailable")
)

type Store interface {
	TakeAuthenticationAdmission(context.Context, []byte, int) (bool, time.Duration, error)
}

type Limiter struct {
	store       Store
	key         secrets.MasterKey
	active      chan struct{}
	now         func() time.Time
	deniedUntil *[3]atomic.Pointer[time.Time] // fixed cardinality; preserves monotonic deadlines
}

func (Limiter) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "authentication admission")
}

func NewLimiter(store Store, key secrets.MasterKey) (*Limiter, error) {
	if store == nil {
		return nil, ErrUnavailable
	}
	return &Limiter{store: store, key: key, active: make(chan struct{}, 8), now: time.Now, deniedUntil: new([3]atomic.Pointer[time.Time])}, nil
}

// Acquire holds a bounded local admission slot until the caller releases it.
// Shared PostgreSQL minute windows are consumed before downstream work begins.
func (l *Limiter) Acquire(ctx context.Context, kind Kind, address string) (func(), time.Duration, error) {
	if ctx.Err() != nil || address == "" || (kind != Login && kind != Credentials) {
		return nil, 0, ErrUnavailable
	}
	// Cache only aggregate denials. Never cache a successful admission or an
	// identity/permission decision, and never allocate a per-address cache.
	if until := l.deniedUntil[kind].Load(); until != nil {
		if remaining := until.Sub(l.now()); remaining > 0 {
			return nil, remaining, ErrLimited
		}
	}
	select {
	case l.active <- struct{}{}:
	default:
		return nil, time.Second, ErrLimited
	}
	var once sync.Once
	release := func() { once.Do(func() { <-l.active }) }
	admissionContext, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	label, global, perAddress := "login", 600, 30
	if kind == Credentials {
		label, global, perAddress = "credentials", 120, 10
	}
	for index, scope := range []struct {
		identity string
		maximum  int
	}{
		{label + "/global", global}, {label + "/address/" + address, perAddress},
	} {
		bucket, err := l.key.KeyedDigest("authentication-admission", []byte(scope.identity))
		if err != nil {
			release()
			return nil, 0, ErrUnavailable
		}
		allowed, retryAfter, err := l.store.TakeAuthenticationAdmission(admissionContext, bucket, scope.maximum)
		if err != nil {
			release()
			return nil, 0, ErrUnavailable
		}
		if !allowed {
			release()
			if index == 0 {
				until := l.now().Add(min(time.Minute+time.Second, max(time.Second, retryAfter)))
				l.deniedUntil[kind].Store(&until)
			}
			return nil, max(time.Second, retryAfter), ErrLimited
		}
	}
	return release, 0, nil
}
