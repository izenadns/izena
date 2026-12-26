package connector

import (
	"container/list"
	"context"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/requestcontext"
)

const (
	transportPoolCapacity = 32
	maxConcurrentRequests = 64
	featureLifetime       = 3 * time.Second
)

// transportPool shares endpoint features and connections, never client
// credentials or authorization decisions. Clients still receive freshly loaded
// keys. The LRU bounds retained idle transports; slots bound active response
// bodies across all connections, including evicted or replaced transports.
type transportPool struct {
	options      HTTPOptions
	mu           sync.Mutex
	entries      map[string]*transportEntry
	lru          list.List
	capacity     int
	slots        chan struct{}
	retiredSlots chan struct{}
	cleanup      sync.WaitGroup
	done         chan struct{}
	cleanupDone  chan struct{}
	closed       bool
}

type transportSettings struct {
	origin, caBundle string
}

type transportEntry struct {
	key       string
	settings  transportSettings
	transport *http.Transport
	element   *list.Element
	retired   bool
	active    int
	drained   chan struct{}
	revision  string
	observed  time.Time
	flags     []byte
}

func newTransportPool(options HTTPOptions, capacity, concurrency int) *transportPool {
	return &transportPool{
		options:      options,
		entries:      make(map[string]*transportEntry),
		capacity:     capacity,
		slots:        make(chan struct{}, concurrency),
		retiredSlots: make(chan struct{}, capacity),
		done:         make(chan struct{}),
		cleanupDone:  make(chan struct{}),
	}
}

func (p *transportPool) Close(ctx context.Context) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		select {
		case <-p.cleanupDone:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	p.closed = true
	close(p.done)
	for _, entry := range p.entries {
		p.retire(entry, false)
	}
	p.mu.Unlock()
	// All cleanup Add calls occur under the lock before closed is published.
	// A consumed shutdown deadline must not stall later process teardown.
	go func() {
		p.cleanup.Wait()
		close(p.cleanupDone)
	}()
	select {
	case <-p.cleanupDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type pooledTransport struct {
	pool     *transportPool
	key      string
	settings transportSettings
	template *http.Transport
}

// Keep one immutable set of connector flags per endpoint. Eviction or a
// registration change causes live discovery, as does a forced refresh.
func (t *pooledTransport) features(revision string, now time.Time) []byte {
	t.pool.mu.Lock()
	defer t.pool.mu.Unlock()
	entry := t.pool.entries[t.key]
	if entry == nil || entry.settings != t.settings || entry.revision != revision || now.Sub(entry.observed) >= featureLifetime {
		return nil
	}
	return entry.flags
}

func (t *pooledTransport) storeFeatures(revision string, started time.Time, flags []byte) {
	t.pool.mu.Lock()
	defer t.pool.mu.Unlock()
	entry := t.pool.entries[t.key]
	if entry != nil && entry.settings == t.settings && started.After(entry.observed) {
		entry.revision, entry.observed, entry.flags = revision, started, flags
	}
}

func (t *pooledTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	p := t.pool
	select {
	case p.slots <- struct{}{}:
	case <-request.Context().Done():
		return nil, request.Context().Err()
	case <-p.done:
		return nil, connector.ErrUnavailable
	}
	entry, err := p.transportFor(request.Context(), t)
	if err != nil {
		<-p.slots
		return nil, err
	}
	release := func() {
		p.mu.Lock()
		entry.active--
		if entry.retired && entry.active == 0 {
			close(entry.drained)
		}
		p.mu.Unlock()
		<-p.slots
	}
	ctx := request.Context()
	if call, ok := ctx.Value(callKey{}).(*invocation); ok && call.request.Operation == abi.InvalidateZoneCache {
		if !requestcontext.AdmitCache(ctx) {
			release()
			if request.Body != nil {
				_ = request.Body.Close()
			}
			return nil, connector.ErrUnavailable
		}
	}
	response, err := entry.transport.RoundTrip(request)
	if err != nil || response.Body == nil {
		release()
		return response, err
	}
	response.Body = &pooledBody{ReadCloser: response.Body, release: release}
	return response, nil
}

func (p *transportPool) transportFor(ctx context.Context, t *pooledTransport) (*transportEntry, error) {
	reserved := false
	defer func() {
		if reserved {
			<-p.retiredSlots
		}
	}()
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, connector.ErrUnavailable
		}
		if err := ctx.Err(); err != nil {
			p.mu.Unlock()
			return nil, err
		}
		old := p.entries[t.key]
		if old != nil && old.settings == t.settings {
			old.active++
			p.lru.MoveToFront(old.element)
			p.mu.Unlock()
			return old, nil
		}
		if old == nil && len(p.entries) >= p.capacity {
			old = p.lru.Back().Value.(*transportEntry)
		}
		if old != nil && !reserved {
			p.mu.Unlock()
			// Reserve cleanup capacity before retiring anything. A stalled old
			// socket can delay further replacements, not grow an unbounded list.
			select {
			case p.retiredSlots <- struct{}{}:
				reserved = true
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-p.done:
				return nil, connector.ErrUnavailable
			}
			continue
		}
		if old != nil {
			p.retire(old, true)
			reserved = false
		}
		entry := &transportEntry{key: t.key, settings: t.settings, transport: t.template.Clone(), active: 1, drained: make(chan struct{})}
		entry.element = p.lru.PushFront(entry)
		p.entries[t.key] = entry
		p.mu.Unlock()
		return entry, nil
	}
}

// retire runs under the lock, but socket I/O never does. At most capacity
// retired entries exist during service, plus capacity final entries at close.
func (p *transportPool) retire(entry *transportEntry, reserved bool) {
	entry.retired = true
	delete(p.entries, entry.key)
	p.lru.Remove(entry.element)
	if entry.active == 0 {
		close(entry.drained)
	}
	p.cleanup.Add(1)
	go func() {
		defer p.cleanup.Done()
		if reserved {
			defer func() { <-p.retiredSlots }()
		}
		entry.transport.CloseIdleConnections()
		<-entry.drained
		// A request acquired before retirement may only dial afterwards. Wait
		// for its body close before the final idle cleanup, without delaying it.
		entry.transport.CloseIdleConnections()
	}()
}

type pooledBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
	err     error
}

func (b *pooledBody) Close() error {
	b.once.Do(func() { b.err = b.ReadCloser.Close(); b.release() })
	return b.err
}
