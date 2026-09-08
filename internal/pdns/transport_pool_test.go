package pdns

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTransportPoolReusesConnectionsWithFreshCredentials(t *testing.T) {
	var connections atomic.Int32
	var wanted atomic.Value
	type requestSettings struct{ key, serverID string }
	wanted.Store(requestSettings{key: "first-request-value", serverID: "0"})
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		current := wanted.Load().(requestSettings)
		if request.Header.Get("X-API-Key") != current.key {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		if request.URL.Path != "/api/v1/servers/"+current.serverID+"/zones" {
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = writer.Write([]byte(`[]`))
	}))
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	upstream.Start()
	t.Cleanup(upstream.Close)
	pool, err := NewTransportPool(4, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	for index := range 20 {
		current := requestSettings{key: "first-request-value", serverID: strconv.Itoa(index)}
		if index >= 10 {
			current.key = "rotated-request-value"
		}
		wanted.Store(current)
		timeout, actionTimeout := 10*time.Second, time.Minute
		if index%2 != 0 {
			timeout, actionTimeout = actionTimeout, timeout
		}
		client, err := pool.NewClient(Config{ConnectionID: "one", BaseURL: upstream.URL, APIKey: current.key, ServerID: current.serverID, Timeout: timeout, ActionTimeout: actionTimeout})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.ListZones(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if connections.Load() != 1 {
		t.Fatalf("twenty acquisitions with rotation opened %d connections, want one", connections.Load())
	}
}

func TestTransportPoolBoundsConcurrentRequestsAcrossEvictedConnections(t *testing.T) {
	var active, maximum atomic.Int32
	entered := make(chan struct{}, 40)
	release := make(chan struct{})
	var releaseOnce sync.Once
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		current := active.Add(1)
		defer active.Add(-1)
		for old := maximum.Load(); old < current && !maximum.CompareAndSwap(old, current); old = maximum.Load() {
		}
		entered <- struct{}{}
		<-release
		_, _ = writer.Write([]byte(`[]`))
	}))
	t.Cleanup(upstream.Close)
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	pool, err := NewTransportPool(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	results := make(chan error, 40)
	var workers sync.WaitGroup
	for index := range 40 {
		workers.Go(func() {
			client, err := pool.NewClient(Config{ConnectionID: strconv.Itoa(index), BaseURL: upstream.URL})
			if err == nil {
				_, err = client.ListZones(context.Background())
			}
			results <- err
		})
	}
	awaitPoolEvent(t, entered)
	awaitPoolEvent(t, entered)
	releaseOnce.Do(func() { close(release) })
	workers.Wait()
	for range 40 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if maximum.Load() > 2 {
		t.Fatalf("aggregate upstream concurrency = %d, want <=2", maximum.Load())
	}
}

func TestTransportPoolEvictionAndShutdownCloseIdleConnections(t *testing.T) {
	closed := make(chan struct{}, 4)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { _, _ = writer.Write([]byte(`[]`)) }))
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	upstream.Start()
	t.Cleanup(upstream.Close)
	pool, err := NewTransportPool(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	for _, id := range []string{"a", "b"} {
		client, err := pool.NewClient(Config{ConnectionID: id, BaseURL: upstream.URL})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.ListZones(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("eviction retained the old idle connection")
	}
	if err := pool.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("shutdown retained an idle connection")
	}
	if _, err := pool.NewClient(Config{ConnectionID: "a", BaseURL: upstream.URL}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("closed pool client error = %v", err)
	}
}

func TestRetiredTransportClosesTheConnectionAfterItsActiveResponse(t *testing.T) {
	entered, release, closed := make(chan struct{}), make(chan struct{}), make(chan struct{}, 4)
	var releaseOnce sync.Once
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.Contains(request.URL.Path, "/servers/a/") {
			close(entered)
			<-release
		}
		_, _ = writer.Write([]byte(`[]`))
	}))
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	upstream.Start()
	t.Cleanup(upstream.Close)
	pool, err := NewTransportPool(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }); _ = pool.Close(context.Background()) })
	first, err := pool.NewClient(Config{ConnectionID: "a", ServerID: "a", BaseURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := first.ListZones(context.Background()); result <- err }()
	awaitPoolEvent(t, entered)
	second, err := pool.NewClient(Config{ConnectionID: "b", ServerID: "b", BaseURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.ListZones(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
		t.Fatal("eviction interrupted an active connection")
	default:
	}
	releaseOnce.Do(func() { close(release) })
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	awaitPoolEvent(t, closed)
}

func TestTransportPoolTrustChangesCannotReuseAnAuthenticatedTLSConnection(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { _, _ = writer.Write([]byte(`[]`)) }))
	t.Cleanup(upstream.Close)
	certificate := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}))
	pool, err := NewTransportPool(2, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	for _, bundle := range []string{certificate, "", certificate} {
		client, err := pool.NewClient(Config{ConnectionID: "a", BaseURL: upstream.URL, CABundlePEM: bundle})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.ListZones(context.Background())
		if bundle == "" && !errors.Is(err, ErrTLS) {
			t.Fatalf("removed CA bypassed TLS validation: %v", err)
		}
		if bundle != "" && err != nil {
			t.Fatal(err)
		}
		if bundle != "" {
			other, err := pool.NewClient(Config{ConnectionID: "other", BaseURL: upstream.URL})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := other.ListZones(context.Background()); !errors.Is(err, ErrTLS) {
				t.Fatalf("another connection borrowed custom trust: %v", err)
			}
		}
	}
}

func TestPooledMutationsNeitherFollowRedirectsNorRetryLostResponses(t *testing.T) {
	for _, outcome := range []string{"redirect", "lost response"} {
		t.Run(outcome, func(t *testing.T) {
			var writes, forwarded atomic.Int32
			destination := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				forwarded.Add(1)
				writer.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(destination.Close)
			upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Method == http.MethodGet {
					_, _ = writer.Write([]byte(`[]`))
					return
				}
				writes.Add(1)
				if outcome == "redirect" {
					writer.Header().Set("Location", destination.URL)
					writer.WriteHeader(http.StatusFound)
					return
				}
				connection, _, err := writer.(http.Hijacker).Hijack()
				if err == nil {
					_ = connection.Close()
				}
			}))
			t.Cleanup(upstream.Close)
			pool, err := NewTransportPool(1, 1)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pool.Close(context.Background()) })
			client, err := pool.NewClient(Config{ConnectionID: "a", BaseURL: upstream.URL, APIKey: "request-only-value"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.ListZones(context.Background()); err != nil {
				t.Fatal(err)
			}
			_, err = client.Do(context.Background(), http.MethodPut, []string{"zones", "example.test."}, []byte(`{"kind":"Native"}`))
			want := ErrUnavailable
			if outcome == "redirect" {
				want = ErrRedirect
			}
			if !errors.Is(err, want) {
				t.Fatalf("pooled mutation error = %v, want %v", err, want)
			}
			if writes.Load() != 1 || forwarded.Load() != 0 {
				t.Fatalf("pooled mutation attempted %d writes and %d redirected requests", writes.Load(), forwarded.Load())
			}
			if _, err := client.ListZones(context.Background()); err != nil {
				t.Fatalf("failed mutation retained its concurrency slot: %v", err)
			}
		})
	}
}

func TestTransportPoolCloseUnblocksWaitersWithoutInterruptingAnActiveResponse(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		_, _ = writer.Write([]byte(`[]`))
	}))
	t.Cleanup(upstream.Close)
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	pool, err := NewTransportPool(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	client, err := pool.NewClient(Config{ConnectionID: "a", BaseURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	active := make(chan error, 1)
	go func() { _, err := client.ListZones(context.Background()); active <- err }()
	awaitPoolEvent(t, entered)
	waiting := make(chan error, 1)
	go func() { _, err := client.ListZones(context.Background()); waiting <- err }()
	closeResult := make(chan error, 1)
	go func() { closeResult <- pool.Close(context.Background()) }()
	select {
	case err := <-waiting:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("closed wait error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("pool close left a request waiting for a slot")
	}
	releaseOnce.Do(func() { close(release) })
	if err := <-active; err != nil {
		t.Fatalf("pool cleanup interrupted an active body: %v", err)
	}
	if err := <-closeResult; err != nil {
		t.Fatal(err)
	}
}

func TestPooledRequestDeadlineIncludesWaitingForAnUpstreamSlot(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		_, _ = writer.Write([]byte(`[]`))
	}))
	t.Cleanup(upstream.Close)
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	pool, err := NewTransportPool(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	client, err := pool.NewClient(Config{ConnectionID: "a", BaseURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	active := make(chan error, 1)
	go func() { _, err := client.ListZones(context.Background()); active <- err }()
	awaitPoolEvent(t, entered)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if _, err := client.ListZones(ctx); !errors.Is(err, ErrTimeout) {
		t.Fatalf("waiting request error = %v, want timeout", err)
	}
	if calls.Load() != 1 {
		t.Fatal("waiting request reached PowerDNS without an available slot")
	}
	releaseOnce.Do(func() { close(release) })
	if err := <-active; err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListZones(context.Background()); err != nil {
		t.Fatalf("expired waiter leaked capacity: %v", err)
	}
}

func awaitPoolEvent(t *testing.T, event <-chan struct{}) {
	t.Helper()
	select {
	case <-event:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream operation did not reach its test barrier")
	}
}

type gatedCloseConnection struct {
	net.Conn
	once    sync.Once
	closing chan struct{}
	release <-chan struct{}
}

func (c *gatedCloseConnection) Close() error {
	c.once.Do(func() { close(c.closing); <-c.release })
	return c.Conn.Close()
}

func TestTransportPoolShutdownDeadlineDoesNotWaitForSocketClose(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { _, _ = writer.Write([]byte(`[]`)) }))
	t.Cleanup(upstream.Close)
	pool, err := NewTransportPool(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	closing, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }); _ = pool.Close(context.Background()) })
	client, err := pool.NewClient(Config{ConnectionID: "a", BaseURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	// Inject a stalled socket close, not a fake HTTP success or a TLS bypass.
	template := client.http.Transport.(*pooledTransport).template
	dial := template.DialContext
	template.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &gatedCloseConnection{Conn: connection, closing: closing, release: release}, nil
	}
	if _, err := client.ListZones(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- pool.Close(ctx) }()
	awaitPoolEvent(t, closing)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("bounded close error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("pool close ignored its shutdown context")
	}
	releaseOnce.Do(func() { close(release) })
	if err := pool.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestTransportReplacementDoesNotWaitForOldSocketCleanup(t *testing.T) {
	var requests atomic.Int32
	handler := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { requests.Add(1); _, _ = writer.Write([]byte(`[]`)) })
	first, second := httptest.NewServer(handler), httptest.NewServer(handler)
	t.Cleanup(first.Close)
	t.Cleanup(second.Close)
	pool, err := NewTransportPool(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	closing, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }); _ = pool.Close(context.Background()) })
	client, err := pool.NewClient(Config{ConnectionID: "a", BaseURL: first.URL})
	if err != nil {
		t.Fatal(err)
	}
	template := client.http.Transport.(*pooledTransport).template
	dial := template.DialContext
	template.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &gatedCloseConnection{Conn: connection, closing: closing, release: release}, nil
	}
	if _, err := client.ListZones(context.Background()); err != nil {
		t.Fatal(err)
	}
	replacement, err := pool.NewClient(Config{ConnectionID: "a", BaseURL: second.URL})
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := replacement.ListZones(context.Background()); result <- err }()
	awaitPoolEvent(t, closing)
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("new origin request waited for old socket cleanup")
	}
	other, err := pool.NewClient(Config{ConnectionID: "other", BaseURL: second.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if _, err := other.ListZones(ctx); !errors.Is(err, ErrTimeout) {
		t.Fatalf("full retirement budget error = %v", err)
	}
	if requests.Load() != 2 {
		t.Fatal("full retirement budget admitted another transport")
	}
	if _, err := replacement.ListZones(context.Background()); err != nil {
		t.Fatalf("retirement backlog blocked compatible traffic: %v", err)
	}
	releaseOnce.Do(func() { close(release) })
	if _, err := other.ListZones(context.Background()); err != nil {
		t.Fatalf("released cleanup capacity did not recover: %v", err)
	}
}

func TestTransportPoolOriginAndConnectionChangesDoNotMixHeaders(t *testing.T) {
	var wrong atomic.Bool
	first := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("X-API-Key") != "first-origin-value" {
			wrong.Store(true)
		}
		_, _ = writer.Write([]byte(`[]`))
	}))
	second := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("X-API-Key") != "second-origin-value" {
			wrong.Store(true)
		}
		_, _ = writer.Write([]byte(`[]`))
	}))
	t.Cleanup(first.Close)
	t.Cleanup(second.Close)
	pool, err := NewTransportPool(2, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	for _, config := range []Config{
		{ConnectionID: "a", BaseURL: first.URL, APIKey: "first-origin-value"},
		{ConnectionID: "a", BaseURL: second.URL, APIKey: "second-origin-value"},
		{ConnectionID: "b", BaseURL: first.URL, APIKey: "first-origin-value"},
		{ConnectionID: "a", BaseURL: second.URL, APIKey: "second-origin-value"},
	} {
		client, err := pool.NewClient(config)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.ListZones(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if wrong.Load() {
		t.Fatal("origin or connection change sent another request's credential")
	}
}
