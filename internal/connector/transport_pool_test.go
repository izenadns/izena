package connector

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

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
)

func TestEndpointFeatures(t *testing.T) {
	pool := newTransportPool(HTTPOptions{}, 2, 1)
	endpoint := &pooledTransport{pool: pool, key: "a"}
	pool.entries["a"] = &transportEntry{}
	other := &pooledTransport{pool: pool, key: "b"}
	const flags = `{"enabled":true}`
	now := time.Now()
	endpoint.storeFeatures("v1", now, []byte(flags))
	endpoint.storeFeatures("v1", now.Add(-time.Second), []byte("{}"))
	if string(endpoint.features("v1", now)) != flags {
		t.Fatal("late discovery replaced newer features")
	}
	if other.features("v1", now) != nil || endpoint.features("v2", now) != nil ||
		endpoint.features("", now) != nil || endpoint.features("v1", now.Add(featureLifetime)) != nil {
		t.Fatal("features escaped their endpoint, revision or lifetime")
	}
}

func TestTransportPoolReusesConnectionsWithFreshCredentials(t *testing.T) {
	var connections atomic.Int32
	var wanted atomic.Value
	type requestSettings struct{ key, serverID string }
	wanted.Store(requestSettings{key: "first-request-value", serverID: "0"})
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		current := wanted.Load().(requestSettings)
		if request.Header.Get("X-Fixture-Token") != current.key {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		if request.URL.Path != "/accounts/"+current.serverID+"/zones" {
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
	pool := newTransportPool(HTTPOptions{Timeout: time.Second, ActionTimeout: time.Minute}, 4, 4)
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	for index := range 20 {
		current := requestSettings{key: "first-request-value", serverID: strconv.Itoa(index)}
		if index >= 10 {
			current.key = "rotated-request-value"
		}
		wanted.Store(current)
		client, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: "one", BaseURL: upstream.URL, Token: current.key, Account: current.serverID})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.read(context.Background()); err != nil {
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
	pool := newTransportPool(HTTPOptions{Timeout: time.Second, ActionTimeout: time.Minute}, 1, 2)
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	results := make(chan error, 40)
	var workers sync.WaitGroup
	for index := range 40 {
		workers.Go(func() {
			client, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: strconv.Itoa(index), BaseURL: upstream.URL})
			if err == nil {
				_, err = client.read(context.Background())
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
	pool := newTransportPool(HTTPOptions{Timeout: time.Second, ActionTimeout: time.Minute}, 1, 2)
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	for _, id := range []string{"a", "b"} {
		client, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: id, BaseURL: upstream.URL})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.read(context.Background()); err != nil {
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
	if _, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: "a", BaseURL: upstream.URL}); !errors.Is(err, connector.ErrUnavailable) {
		t.Fatalf("closed pool client error = %v", err)
	}
}

func TestRetiredTransportClosesTheConnectionAfterItsActiveResponse(t *testing.T) {
	entered, release, closed := make(chan struct{}), make(chan struct{}), make(chan struct{}, 4)
	var releaseOnce sync.Once
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.Contains(request.URL.Path, "/accounts/a/") {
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
	pool := newTransportPool(HTTPOptions{Timeout: time.Second, ActionTimeout: time.Minute}, 1, 2)
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }); _ = pool.Close(context.Background()) })
	first, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: "a", Account: "a", BaseURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := first.read(context.Background()); result <- err }()
	awaitPoolEvent(t, entered)
	second, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: "b", Account: "b", BaseURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.read(context.Background()); err != nil {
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
	pool := newTransportPool(HTTPOptions{Timeout: time.Second, ActionTimeout: time.Minute}, 2, 2)
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	for _, bundle := range []string{certificate, "", certificate} {
		client, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: "a", BaseURL: upstream.URL, CABundlePEM: bundle})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.read(context.Background())
		if bundle == "" && !errors.Is(err, connector.ErrTLS) {
			t.Fatalf("removed CA bypassed TLS validation: %v", err)
		}
		if bundle != "" && err != nil {
			t.Fatal(err)
		}
		if bundle != "" {
			other, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: "other", BaseURL: upstream.URL})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := other.read(context.Background()); !errors.Is(err, connector.ErrTLS) {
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
			pool := newTransportPool(HTTPOptions{Timeout: time.Second, ActionTimeout: time.Minute}, 1, 1)
			t.Cleanup(func() { _ = pool.Close(context.Background()) })
			client, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: "a", BaseURL: upstream.URL, Token: "request-only-value"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.read(context.Background()); err != nil {
				t.Fatal(err)
			}
			result, err := client.request(context.Background(), http.MethodPut, []string{"zones", "example.test."}, []byte(`{"kind":"Native"}`))
			if outcome == "redirect" {
				if err != nil || result.Status != http.StatusFound {
					t.Fatalf("redirect status/error = %d, %v", result.Status, err)
				}
			} else if !errors.Is(err, connector.ErrUnavailable) {
				t.Fatalf("lost response error = %v", err)
			}

			if writes.Load() != 1 || forwarded.Load() != 0 {
				t.Fatalf("pooled mutation attempted %d writes and %d redirected requests", writes.Load(), forwarded.Load())
			}
			if _, err := client.read(context.Background()); err != nil {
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
	pool := newTransportPool(HTTPOptions{Timeout: time.Second, ActionTimeout: time.Minute}, 1, 1)
	client, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: "a", BaseURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	active := make(chan error, 1)
	go func() { _, err := client.read(context.Background()); active <- err }()
	awaitPoolEvent(t, entered)
	waiting := make(chan error, 1)
	go func() { _, err := client.read(context.Background()); waiting <- err }()
	closeResult := make(chan error, 1)
	go func() { closeResult <- pool.Close(context.Background()) }()
	select {
	case err := <-waiting:
		if !errors.Is(err, connector.ErrUnavailable) {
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
	pool := newTransportPool(HTTPOptions{Timeout: time.Second, ActionTimeout: time.Minute}, 1, 1)
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	client, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: "a", BaseURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	active := make(chan error, 1)
	go func() { _, err := client.read(context.Background()); active <- err }()
	awaitPoolEvent(t, entered)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if _, err := client.read(ctx); !errors.Is(err, connector.ErrTimeout) {
		t.Fatalf("waiting request error = %v, want timeout", err)
	}
	if calls.Load() != 1 {
		t.Fatal("waiting request reached the upstream without an available slot")
	}
	releaseOnce.Do(func() { close(release) })
	if err := <-active; err != nil {
		t.Fatal(err)
	}
	if _, err := client.read(context.Background()); err != nil {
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
	pool := newTransportPool(HTTPOptions{Timeout: time.Second, ActionTimeout: time.Minute}, 1, 1)
	closing, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }); _ = pool.Close(context.Background()) })
	client, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: "a", BaseURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	// Inject a stalled socket close, not a fake HTTP success or a TLS bypass.
	template := client.client.Transport.(*pooledTransport).template
	dial := template.DialContext
	template.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &gatedCloseConnection{Conn: connection, closing: closing, release: release}, nil
	}
	if _, err := client.read(context.Background()); err != nil {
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
	pool := newTransportPool(HTTPOptions{Timeout: time.Second, ActionTimeout: time.Minute}, 1, 2)
	closing, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }); _ = pool.Close(context.Background()) })
	client, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: "a", BaseURL: first.URL})
	if err != nil {
		t.Fatal(err)
	}
	template := client.client.Transport.(*pooledTransport).template
	dial := template.DialContext
	template.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &gatedCloseConnection{Conn: connection, closing: closing, release: release}, nil
	}
	if _, err := client.read(context.Background()); err != nil {
		t.Fatal(err)
	}
	replacement, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: "a", BaseURL: second.URL})
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := replacement.read(context.Background()); result <- err }()
	awaitPoolEvent(t, closing)
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("new origin request waited for old socket cleanup")
	}
	other, err := bindFixture(pool, fixtureHTTPConfig{ConnectionID: "other", BaseURL: second.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if _, err := other.read(ctx); !errors.Is(err, connector.ErrTimeout) {
		t.Fatalf("full retirement budget error = %v", err)
	}
	if requests.Load() != 2 {
		t.Fatal("full retirement budget admitted another transport")
	}
	if _, err := replacement.read(context.Background()); err != nil {
		t.Fatalf("retirement backlog blocked compatible traffic: %v", err)
	}
	releaseOnce.Do(func() { close(release) })
	if _, err := other.read(context.Background()); err != nil {
		t.Fatalf("released cleanup capacity did not recover: %v", err)
	}
}

func TestTransportPoolOriginAndConnectionChangesDoNotMixHeaders(t *testing.T) {
	var wrong atomic.Bool
	first := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("X-Fixture-Token") != "first-origin-value" {
			wrong.Store(true)
		}
		_, _ = writer.Write([]byte(`[]`))
	}))
	second := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("X-Fixture-Token") != "second-origin-value" {
			wrong.Store(true)
		}
		_, _ = writer.Write([]byte(`[]`))
	}))
	t.Cleanup(first.Close)
	t.Cleanup(second.Close)
	pool := newTransportPool(HTTPOptions{Timeout: time.Second, ActionTimeout: time.Minute}, 2, 2)
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	for _, config := range []fixtureHTTPConfig{
		{ConnectionID: "a", BaseURL: first.URL, Token: "first-origin-value"},
		{ConnectionID: "a", BaseURL: second.URL, Token: "second-origin-value"},
		{ConnectionID: "b", BaseURL: first.URL, Token: "first-origin-value"},
		{ConnectionID: "a", BaseURL: second.URL, Token: "second-origin-value"},
	} {
		client, err := bindFixture(pool, config)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.read(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if wrong.Load() {
		t.Fatal("origin or connection change sent another request's credential")
	}
}

type fixtureHTTPConfig struct {
	ConnectionID, BaseURL, Token, Account, CABundlePEM string
}

type pooledFixture struct {
	*httpConnection
	account string
}

func bindFixture(pool *transportPool, cfg fixtureHTTPConfig) (*pooledFixture, error) {
	manifest := abi.Manifest{
		Description: connector.Description{ID: "fixture"},
		HTTP: abi.HTTPBinding{
			URLSetting: "endpoint", CASetting: "ca",
			Credentials: []abi.HTTPHeaderCredential{{Header: "X-Fixture-Token", SecretField: "token"}},
		},
	}
	connection, err := pool.bind(manifest, connector.ConnectionConfig{
		ConnectionID: cfg.ConnectionID,
		Settings:     map[string]string{"endpoint": cfg.BaseURL, "ca": cfg.CABundlePEM},
		Secrets:      map[string]string{"token": cfg.Token},
	})
	if err != nil {
		return nil, err
	}
	if cfg.Account == "" {
		cfg.Account = "default"
	}
	return &pooledFixture{httpConnection: connection, account: cfg.Account}, nil
}

func (f *pooledFixture) read(ctx context.Context) (abi.HTTPResponse, error) {
	return f.request(ctx, http.MethodGet, []string{"zones"}, nil)
}

func (f *pooledFixture) request(ctx context.Context, method string, parts []string, body []byte) (abi.HTTPResponse, error) {
	return f.exchange(ctx, abi.UpdateZone, abi.HTTPRequest{
		Method: method, Parts: append([]string{"accounts", f.account}, parts...), Body: body, Limit: 4096,
	})
}
