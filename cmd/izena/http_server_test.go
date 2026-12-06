package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/buildinfo"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/observability"
)

func TestPrometheusMetricsStayOffTheApplicationListener(t *testing.T) {
	cfg := &config.Config{Telemetry: config.TelemetryConfig{Prometheus: config.PrometheusConfig{Enabled: true, Address: "127.0.0.1:0"}}}
	telemetry, err := observability.NewTelemetry(context.Background(), cfg.Telemetry, buildinfo.Current(), nil)
	if err != nil {
		t.Fatalf("NewTelemetry() error = %v", err)
	}
	t.Cleanup(func() { _ = telemetry.Shutdown(context.Background()) })
	telemetry.Metrics().ObserveDNSProvider(context.Background(), "powerdns-authoritative", "list_zones_page", http.StatusOK, "", time.Millisecond)

	application := newHTTPServer(cfg, context.Background(), httpDependencies{Telemetry: telemetry}).Handler
	for _, path := range []string{"/metrics", "/metrics/unknown"} {
		response := httptest.NewRecorder()
		application.ServeHTTP(response, httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), "<!doctype html>") {
			t.Fatalf("application GET %s: status %d, want 404 without SPA fallback", path, response.Code)
		}
	}

	metrics := newMetricsServer(cfg.Telemetry.Prometheus.Address, telemetry.MetricsHandler(), cfg.HTTP)
	if err := metrics.Start(t.Context()); err != nil {
		t.Fatalf("metrics server start error = %v", err)
	}
	t.Cleanup(func() { _ = metrics.Close(context.Background()) })
	base := "http://" + metrics.listener.Addr().String()
	for path, want := range map[string]int{"/metrics": http.StatusOK, "/": http.StatusNotFound, "/api/v1/environments": http.StatusNotFound} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatalf("metrics GET %s error = %v", path, err)
		}
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("metrics GET %s: status %d, want %d", path, response.StatusCode, want)
		}
		if want == http.StatusOK && !strings.Contains(string(body), `izena_dns_provider_request_duration_seconds_count{http_response_status_code="200",izena_dns_provider_id="powerdns-authoritative",izena_dns_provider_operation="list_zones_page"} 1`) {
			t.Fatal("metrics listener did not expose the shared PowerDNS observations")
		}
	}
}

func TestHTTPServerDoesNotForwardPanicDetails(t *testing.T) {
	var output strings.Builder
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{})
	if server.ErrorLog == nil {
		t.Fatal("default HTTP logger would expose diagnostics")
	}
	writer, ok := server.ErrorLog.Writer().(serverErrorLog)
	if !ok {
		t.Fatal("server error logger missing")
	}
	writer.logger = slog.New(slog.NewTextHandler(&output, nil))
	server.ErrorLog.SetOutput(writer)
	server.ErrorLog.Print("http: panic serving client: private-handler-detail")
	if !strings.Contains(output.String(), "HTTP server error") || strings.Contains(output.String(), "private-handler-detail") {
		t.Error("expected only the fixed HTTP server diagnostic")
	}
}

func TestHTTPServerRejectsSlowHeaders(t *testing.T) {
	server := newHTTPServer(&config.Config{HTTP: config.HTTPConfig{ReadHeaderTimeout: 50 * time.Millisecond}}, context.Background(), httpDependencies{})
	listener, serveDone := serveTestHTTPServer(t, server)

	connection, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial server: %v", err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	if _, err := io.WriteString(connection, "GET / HTTP/1.1\r\nHost: izena.test\r\n"); err != nil {
		t.Fatalf("write partial request: %v", err)
	}
	if err := connection.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}

	response, err := bufio.NewReader(connection).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read timeout response: %v", err)
	}
	if response != "" && !strings.Contains(response, "408") {
		t.Fatalf("slow-header response = %q, want connection rejection or HTTP 408", response)
	}

	shutdownTestHTTPServer(t, server, serveDone)
}

func TestHTTPBudgetInterruptsBodyReadsWithoutExtendingReadTimeout(t *testing.T) {
	for _, readTimeout := range []time.Duration{30 * time.Second, 30 * time.Millisecond} {
		t.Run(readTimeout.String(), func(t *testing.T) {
			// This small constructor-only budget keeps the real socket check fast:
			// 1.6s write time leaves 300ms work, 300ms cleanup and 1s response.
			server := newHTTPServer(&config.Config{HTTP: config.HTTPConfig{WriteTimeout: 1600 * time.Millisecond, ReadTimeout: readTimeout}}, context.Background(), httpDependencies{})
			listener, serveDone := serveTestHTTPServer(t, server)
			t.Cleanup(func() { shutdownTestHTTPServer(t, server, serveDone) })
			connection, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = connection.Close() })
			started := time.Now()
			if _, err := io.WriteString(connection, "POST /api/v1/environments HTTP/1.1\r\nHost: izena.test\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"name\":\""); err != nil {
				t.Fatal(err)
			}
			if err := connection.SetReadDeadline(started.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(connection), nil)
			if err != nil {
				t.Fatalf("stalled body did not return an HTTP response: %v", err)
			}
			defer func() { _ = response.Body.Close() }()
			if response.StatusCode != http.StatusBadRequest {
				t.Fatalf("stalled body status = %d", response.StatusCode)
			}
			limit := 500 * time.Millisecond
			if readTimeout < 100*time.Millisecond {
				limit = 200 * time.Millisecond
			}
			if elapsed := time.Since(started); elapsed >= limit {
				t.Fatalf("body read lasted %v; want under %v", elapsed, limit)
			}
		})
	}
}

func TestHTTPServerShutdownDrainsInFlightWorkAndStopsAcceptingRequests(t *testing.T) {
	requestStarted := make(chan struct{})
	releaseRequest := make(chan struct{})
	processContext, stopProcess := context.WithCancel(context.Background())
	t.Cleanup(stopProcess)
	server := newHTTPServer(&config.Config{}, processContext, httpDependencies{})
	server.Handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/in-flight" {
			http.NotFound(writer, request)
			return
		}
		close(requestStarted)
		select {
		case <-request.Context().Done():
			writer.WriteHeader(http.StatusBadGateway)
		case <-releaseRequest:
			writer.WriteHeader(http.StatusNoContent)
		}
	})
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	trackedListener := &closeTrackingListener{Listener: listener, closed: make(chan struct{})}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(trackedListener)
	}()

	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	t.Cleanup(func() { client.CloseIdleConnections() })
	baseURL := "http://" + listener.Addr().String()
	inFlight := make(chan error, 1)
	go func() {
		request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/in-flight", nil)
		if err != nil {
			inFlight <- err
			return
		}
		response, err := client.Do(request)
		if err != nil {
			inFlight <- err
			return
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != http.StatusNoContent {
			inFlight <- errors.New("in-flight response did not complete")
			return
		}
		inFlight <- nil
	}()
	<-requestStarted
	stopProcess()

	shutdownContext, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	shutdownDone := make(chan error, 1)
	go func() { shutdownDone <- server.Shutdown(shutdownContext) }()
	<-trackedListener.closed

	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/new-work", nil)
	if err != nil {
		t.Fatalf("new-work request: %v", err)
	}
	response, err := client.Do(request)
	if err == nil {
		_ = response.Body.Close()
		t.Fatal("server accepted new work after shutdown began")
	}
	close(releaseRequest)
	if err := <-inFlight; err != nil {
		t.Fatalf("in-flight request = %v, want completion", err)
	}
	if err := <-shutdownDone; err != nil {
		t.Fatalf("shutdown server: %v", err)
	}
	if err := <-serveDone; !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("serve error = %v, want ErrServerClosed", err)
	}
}

func serveTestHTTPServer(t *testing.T, server *http.Server) (net.Listener, <-chan error) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(listener)
	}()
	return listener, serveDone
}

type closeTrackingListener struct {
	net.Listener
	closed    chan struct{}
	closeOnce sync.Once
}

func (listener *closeTrackingListener) Close() error {
	listener.closeOnce.Do(func() { close(listener.closed) })
	return listener.Listener.Close()
}

func shutdownTestHTTPServer(t *testing.T, server *http.Server, serveDone <-chan error) {
	t.Helper()
	shutdownContext, cancel := context.WithTimeout(context.Background(), time.Second)
	t.Cleanup(cancel)
	if err := server.Shutdown(shutdownContext); err != nil {
		t.Fatalf("shutdown server: %v", err)
	}
	if err := <-serveDone; !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("serve error = %v, want ErrServerClosed", err)
	}
}

func TestHealthEndpointsReflectReadiness(t *testing.T) {
	readiness := observability.NewReadiness()
	server := newHTTPServer(&config.Config{}, context.Background(), httpDependencies{Readiness: readiness})

	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/health/live", nil)
	recorder := httptest.NewRecorder()
	server.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("liveness status = %d, want %d", recorder.Code, http.StatusOK)
	}

	request = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/health/ready", nil)
	recorder = httptest.NewRecorder()
	server.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("initial readiness status = %d, want %d", recorder.Code, http.StatusServiceUnavailable)
	}
	readiness.SetReady()
	recorder = httptest.NewRecorder()
	server.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("ready status = %d, want %d", recorder.Code, http.StatusOK)
	}
}
