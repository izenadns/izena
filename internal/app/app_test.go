package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/observability"
)

type recordingComponent struct {
	name          string
	order         *[]string
	startErr      error
	closeDeadline time.Time
}

type deadlineClosingComponent struct{}

func (deadlineClosingComponent) Start(context.Context) error { return nil }

func (deadlineClosingComponent) Close(ctx context.Context) error {
	return ctx.Err()
}

type recordingTelemetry struct {
	order       *[]string
	context     context.Context
	shutdownErr error
}

func (telemetry *recordingTelemetry) Shutdown(ctx context.Context) error {
	telemetry.context = ctx
	*telemetry.order = append(*telemetry.order, "shutdown:telemetry")
	return telemetry.shutdownErr
}

func (component *recordingComponent) Start(context.Context) error {
	*component.order = append(*component.order, "start:"+component.name)
	return component.startErr
}

func (component *recordingComponent) Close(ctx context.Context) error {
	*component.order = append(*component.order, "close:"+component.name)
	component.closeDeadline, _ = ctx.Deadline()
	return nil
}

type recordingServer struct {
	mu                sync.Mutex
	order             *[]string
	started           chan struct{}
	stopped           chan struct{}
	shutdownDeadline  time.Time
	shutdownRemaining time.Duration
	stopOnce          sync.Once
}

func (server *recordingServer) ListenAndServe() error {
	server.mu.Lock()
	*server.order = append(*server.order, "listen")
	server.mu.Unlock()
	close(server.started)
	<-server.stopped
	return http.ErrServerClosed
}

func (server *recordingServer) Shutdown(ctx context.Context) error {
	server.mu.Lock()
	*server.order = append(*server.order, "shutdown")
	server.mu.Unlock()
	server.shutdownDeadline, _ = ctx.Deadline()
	server.shutdownRemaining = time.Until(server.shutdownDeadline)
	server.stopOnce.Do(func() { close(server.stopped) })
	return nil
}

func (server *recordingServer) Close() error {
	server.stopOnce.Do(func() { close(server.stopped) })
	return nil
}

func TestRunClosesPartiallyStartedServicesInReverseOrder(t *testing.T) {
	failure := errors.New("queue start failed")
	var order []string
	err := Run(t.Context(), testConfig(), Dependencies{
		Infrastructure: []Component{
			&recordingComponent{name: "database", order: &order},
			&recordingComponent{name: "authentication", order: &order},
		},
		BuildServices: buildTestServices(Services{Components: []Component{
			&recordingComponent{name: "bootstrap", order: &order},
			&recordingComponent{name: "queue", order: &order, startErr: failure},
		}}),
	})
	if !errors.Is(err, failure) {
		t.Fatalf("Run() error = %v, want %v", err, failure)
	}
	if !slices.Equal(order, []string{
		"start:database", "start:authentication", "start:bootstrap", "start:queue",
		"close:queue", "close:bootstrap", "close:authentication", "close:database",
	}) {
		t.Fatalf("lifecycle order = %v", order)
	}
}

type blockedStartupComponent struct {
	started chan struct{}
	closed  bool
}

func (component *blockedStartupComponent) Start(ctx context.Context) error {
	close(component.started)
	<-ctx.Done()
	return ctx.Err()
}

func (component *blockedStartupComponent) Close(context.Context) error {
	component.closed = true
	return nil
}

func TestRunCancelsBlockedStartupWithoutOpeningHTTP(t *testing.T) {
	component := &blockedStartupComponent{started: make(chan struct{})}
	server := &recordingServer{order: new([]string), started: make(chan struct{}), stopped: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, testConfig(), Dependencies{Infrastructure: []Component{component}, BuildServices: buildTestServices(Services{HTTP: server})})
	}()
	<-component.started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("startup did not stop after cancellation")
	}
	if !component.closed {
		t.Fatal("partially started dependency was not closed")
	}
	select {
	case <-server.started:
		t.Fatal("HTTP server opened during canceled startup")
	default:
	}
}

func TestRunShutsDownAndClosesInReverseOrder(t *testing.T) {
	order := []string{}
	telemetry := &recordingTelemetry{order: &order}
	readiness := observability.NewReadiness()
	database := &recordingComponent{name: "database", order: &order}
	server := &recordingServer{order: &order, started: make(chan struct{}), stopped: make(chan struct{})}
	dependencies := Dependencies{
		Telemetry:      telemetry,
		Infrastructure: []Component{database},
		BuildServices: func() (Services, error) {
			order = append(order, "build:services")
			return Services{Components: []Component{
				&recordingComponent{name: "bootstrap", order: &order},
				&recordingComponent{name: "queue", order: &order},
			}, Readiness: readiness, HTTP: server}, nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, testConfig(), dependencies) }()
	<-server.started
	if !readiness.ReadyContext(t.Context()) {
		t.Error("readiness was not published after the server started")
	}
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run() did not finish after cancellation")
	}
	if readiness.ReadyContext(t.Context()) {
		t.Error("readiness remained published after shutdown")
	}
	if remaining := server.shutdownRemaining; remaining <= 0 || remaining > time.Second {
		t.Fatalf("shutdown deadline remaining = %s, want within configured timeout", remaining)
	}
	if !database.closeDeadline.Equal(server.shutdownDeadline) {
		t.Fatalf("close deadline = %s, want HTTP deadline %s", database.closeDeadline, server.shutdownDeadline)
	}
	if telemetry.context == nil {
		t.Fatal("telemetry was not shut down")
	}
	if telemetryAt, ok := telemetry.context.Deadline(); !ok || !telemetryAt.Equal(database.closeDeadline) {
		t.Fatalf("telemetry shutdown deadline = %s, want existing deadline %s", telemetryAt, database.closeDeadline)
	}

	want := []string{
		"start:database", "build:services", "start:bootstrap", "start:queue",
		"listen", "shutdown", "close:queue", "close:bootstrap", "close:database", "shutdown:telemetry",
	}
	if got := order; !slices.Equal(got, want) {
		t.Fatalf("lifecycle order = %v, want %v", got, want)
	}
}

func buildTestServices(services Services) func() (Services, error) {
	return func() (Services, error) { return services, nil }
}

func testConfig() config.Config {
	return config.Config{HTTP: config.HTTPConfig{ShutdownTimeout: time.Second}}
}

type contextComponent struct {
	ctx context.Context
}

func (component *contextComponent) Start(ctx context.Context) error {
	component.ctx = ctx
	return nil
}

func (*contextComponent) Close(context.Context) error { return nil }

type contextDrainServer struct {
	recordingServer
	component *contextComponent
	drainErr  error
}

func (server *contextDrainServer) Shutdown(ctx context.Context) error {
	server.drainErr = server.component.ctx.Err()
	return server.recordingServer.Shutdown(ctx)
}

func TestRunKeepsDependenciesAliveUntilRequestsDrain(t *testing.T) {
	component := &contextComponent{}
	server := &contextDrainServer{
		recordingServer: recordingServer{order: new([]string), started: make(chan struct{}), stopped: make(chan struct{})},
		component:       component,
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	drained := false
	services := Services{HTTP: server, DrainWorkers: func(ctx context.Context) error {
		select {
		case <-server.stopped:
		default:
			return errors.New("workers stopped before local HTTP requests")
		}
		if _, ok := ctx.Deadline(); !ok {
			return errors.New("unbounded worker drain")
		}
		drained = true
		return component.ctx.Err()
	}}
	go func() {
		done <- Run(ctx, testConfig(), Dependencies{Infrastructure: []Component{component}, BuildServices: buildTestServices(services)})
	}()
	<-server.started
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if server.drainErr != nil {
		t.Fatalf("dependency context was canceled before HTTP drain: %v", server.drainErr)
	}
	if !drained {
		t.Fatal("worker drain was skipped")
	}
	if component.ctx.Err() == nil {
		t.Fatal("dependency context was not canceled after drain")
	}
}

type stalledDrainServer struct {
	shutdownErr     error
	started         chan struct{}
	closed          chan struct{}
	shutdownContext context.Context
	once            sync.Once
}

func (server *stalledDrainServer) ListenAndServe() error {
	close(server.started)
	<-server.closed
	return http.ErrServerClosed
}

func (server *stalledDrainServer) Shutdown(ctx context.Context) error {
	server.shutdownContext = ctx
	<-ctx.Done()
	return server.shutdownErr
}

func (server *stalledDrainServer) Close() error {
	server.once.Do(func() { close(server.closed) })
	return nil
}

func TestRunForcesHTTPClosedWhenDrainExceedsGrace(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"late success", nil},
		{"deadline reported", context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := &stalledDrainServer{
				started: make(chan struct{}), closed: make(chan struct{}), shutdownErr: tc.err,
			}
			telemetry := &recordingTelemetry{order: new([]string)}
			t.Cleanup(func() { _ = server.Close() })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- Run(ctx, config.Config{HTTP: config.HTTPConfig{ShutdownTimeout: time.Millisecond}}, Dependencies{
					Infrastructure: []Component{deadlineClosingComponent{}},
					BuildServices:  buildTestServices(Services{HTTP: server}),
					Telemetry:      telemetry,
				})
			}()
			<-server.started
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("Run() error = %v, want clean signal shutdown", err)
				}
			case <-time.After(time.Second):
				t.Fatal("Run did not finish after shutdown deadline")
			}
			select {
			case <-server.closed:
			default:
				t.Fatal("HTTP connections remained open after the grace period")
			}
			if telemetry.context == nil || telemetry.context != server.shutdownContext || telemetry.context.Err() != context.DeadlineExceeded {
				t.Fatal("telemetry did not receive the exhausted HTTP shutdown context")
			}
		})
	}
}

type immediateServer struct {
	order *[]string
	err   error
}

func (server immediateServer) ListenAndServe() error {
	*server.order = append(*server.order, "listen")
	return server.err
}

func (immediateServer) Shutdown(context.Context) error { return nil }

func (immediateServer) Close() error { return nil }

type failedListenerDrainServer struct {
	immediateServer
	dependency      *contextComponent
	shutdownContext context.Context
	drainErr        error
	exhaustGrace    bool
	forceClosed     bool
}

func (server *failedListenerDrainServer) Shutdown(ctx context.Context) error {
	server.shutdownContext = ctx
	server.drainErr = server.dependency.ctx.Err()
	*server.order = append(*server.order, "drain")
	if server.exhaustGrace {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func (server *failedListenerDrainServer) Close() error {
	server.forceClosed = true
	return nil
}

func TestRunDrainsHTTPAfterListenerFailure(t *testing.T) {
	for _, exhaustGrace := range []bool{false, true} {
		name := "requests drain"
		if exhaustGrace {
			name = "grace expires"
		}
		t.Run(name, func(t *testing.T) {
			var order []string
			failure := errors.New("listener failed")
			dependency := &contextComponent{}
			server := &failedListenerDrainServer{
				immediateServer: immediateServer{order: &order, err: failure},
				dependency:      dependency,
				exhaustGrace:    exhaustGrace,
			}
			telemetry := &recordingTelemetry{order: &order}
			cfg := testConfig()
			if exhaustGrace {
				cfg.HTTP.ShutdownTimeout = time.Millisecond
			}
			err := Run(context.Background(), cfg, Dependencies{
				Infrastructure: []Component{&recordingComponent{name: "database", order: &order}, dependency},
				BuildServices:  buildTestServices(Services{HTTP: server}),
				Telemetry:      telemetry,
			})
			if !errors.Is(err, failure) {
				t.Fatalf("Run() error = %v, want original listener failure", err)
			}
			want := []string{"start:database", "listen", "drain", "close:database", "shutdown:telemetry"}
			if !slices.Equal(order, want) {
				t.Fatalf("lifecycle order = %v, want %v", order, want)
			}
			if server.drainErr != nil {
				t.Fatalf("dependency context canceled before HTTP drain: %v", server.drainErr)
			}
			if dependency.ctx.Err() == nil {
				t.Fatal("dependency context was not canceled after drain")
			}
			if telemetry.context != server.shutdownContext {
				t.Fatal("HTTP drain and telemetry did not share the shutdown budget")
			}
			if server.forceClosed != exhaustGrace {
				t.Fatalf("HTTP force closed = %v, want %v", server.forceClosed, exhaustGrace)
			}
		})
	}
}

func TestRunShutsDownTelemetryOnEarlyExit(t *testing.T) {
	failure := errors.New("dependency failed")
	for _, test := range []struct {
		name      string
		database  bool
		startErr  error
		buildErr  error
		serverErr error
		cancelled bool
		wantErr   error
		wantOrder []string
	}{
		{name: "cancelled before any dependency", cancelled: true, serverErr: http.ErrServerClosed, wantErr: context.Canceled, wantOrder: []string{"report", "shutdown:telemetry"}},
		{name: "cancelled before database", database: true, cancelled: true, wantErr: context.Canceled, wantOrder: []string{"report", "shutdown:telemetry"}},
		{name: "startup failure", database: true, startErr: failure, wantErr: failure, wantOrder: []string{"start:database", "close:database", "report", "shutdown:telemetry"}},
		{name: "service composition fails", database: true, buildErr: failure, wantErr: failure, wantOrder: []string{"start:database", "build:services", "close:database", "report", "shutdown:telemetry"}},
		{name: "no HTTP server", database: true, wantOrder: []string{"start:database", "build:services", "close:database", "shutdown:telemetry"}},
		{name: "no other dependencies", wantOrder: []string{"build:services", "shutdown:telemetry"}},
		{name: "listener failure", database: true, serverErr: failure, wantErr: failure, wantOrder: []string{"start:database", "build:services", "listen", "close:database", "report", "shutdown:telemetry"}},
		{name: "server already closed", serverErr: http.ErrServerClosed, wantOrder: []string{"build:services", "listen", "shutdown:telemetry"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var order []string
			telemetry := &recordingTelemetry{order: &order}
			dependencies := Dependencies{Telemetry: telemetry}
			var reported error
			dependencies.ReportFailure = func(err error) {
				reported = err
				order = append(order, "report")
			}
			database := &recordingComponent{name: "database", order: &order, startErr: test.startErr}
			if test.database {
				dependencies.Infrastructure = []Component{database}
				if test.startErr != nil {
					dependencies.Infrastructure = append(dependencies.Infrastructure, &recordingComponent{name: "authentication", order: &order})
				}
			}
			dependencies.BuildServices = func() (Services, error) {
				order = append(order, "build:services")
				var services Services
				if test.serverErr != nil {
					services.HTTP = immediateServer{order: &order, err: test.serverErr}
				}
				return services, test.buildErr
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if test.cancelled {
				cancel()
			}
			err := Run(ctx, testConfig(), dependencies)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("Run() error = %v, want %v", err, test.wantErr)
			}
			if !errors.Is(reported, err) {
				t.Fatalf("reported failure = %v, want the returned error %v", reported, err)
			}
			if !slices.Equal(order, test.wantOrder) {
				t.Fatalf("lifecycle order = %v, want %v", order, test.wantOrder)
			}
			deadline, ok := telemetry.context.Deadline()
			if !ok {
				t.Fatal("telemetry shutdown has no deadline")
			}
			if test.database && !test.cancelled && !deadline.Equal(database.closeDeadline) {
				t.Fatalf("telemetry deadline = %s, want dependency cleanup deadline %s", deadline, database.closeDeadline)
			}
		})
	}
}

func TestRunLogsTelemetryShutdownFailureWithoutChangingOutcome(t *testing.T) {
	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	var order []string
	telemetry := &recordingTelemetry{order: &order, shutdownErr: errors.New("private exporter diagnostic")}
	if err := Run(context.Background(), testConfig(), Dependencies{Telemetry: telemetry, BuildServices: buildTestServices(Services{})}); err != nil {
		t.Fatalf("Run() error = %v, want telemetry failure to remain non-fatal", err)
	}
	if !strings.Contains(logs.String(), "telemetry_shutdown_failed") || strings.Contains(logs.String(), "private exporter diagnostic") {
		t.Fatalf("telemetry failure log = %s, want safe diagnostic code without exporter detail", logs.String())
	}
}
