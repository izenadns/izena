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
	telemetry.Metrics().ObserveJob(t.Context(), "izena_control_v1", time.Millisecond, time.Second, false)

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
	for path, want := range map[string]int{"/metrics": http.StatusOK, "/": http.StatusNotFound, "/api/v1/users": http.StatusNotFound} {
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
		if want == http.StatusOK && !strings.Contains(string(body), `izena_job_duration_seconds_sum{izena_job_queue="izena_control_v1"} 1`) {
			t.Fatal("metrics listener did not expose the shared job observations")
		}
	}
}

func TestHTTPServerDoesNotForwardPanicDetails(t *testing.T) {
	for name, server := range map[string]*http.Server{
		"application": newHTTPServer(&config.Config{}, t.Context(), httpDependencies{}),
		"metrics":     newMetricsServer("127.0.0.1:0", http.NotFoundHandler(), config.HTTPConfig{}).server,
	} {
		if server.ErrorLog == nil {
			t.Fatalf("%s would expose diagnostics via the default logger", name)
		}
		writer, ok := server.ErrorLog.Writer().(serverErrorLog)
		if !ok {
			t.Fatalf("%s server error logger missing", name)
		}
		var output strings.Builder
		writer.logger = slog.New(slog.NewTextHandler(&output, nil))
		server.ErrorLog.SetOutput(writer)
		server.ErrorLog.Print("http: panic serving client: private-handler-detail")
		if !strings.Contains(output.String(), "HTTP server error") || strings.Contains(output.String(), "private-handler-detail") {
			t.Errorf("%s should emit only the fixed HTTP server diagnostic", name)
		}
	}
}

func TestHTTPServerRejectsSlowHeaders(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	server.Config = newHTTPServer(&config.Config{HTTP: config.HTTPConfig{ReadHeaderTimeout: 50 * time.Millisecond}}, t.Context(), httpDependencies{})
	server.Start()
	t.Cleanup(server.Close)

	connection, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial server: %v", err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	if _, err := io.WriteString(connection, "GET / HTTP/1.1\r\nHost: app.test\r\n"); err != nil {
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
}

func TestHTTPBudgetInterruptsBodyReadsWithoutExtendingReadTimeout(t *testing.T) {
	for _, readTimeout := range []time.Duration{30 * time.Second, 30 * time.Millisecond} {
		t.Run(readTimeout.String(), func(t *testing.T) {
			// This small constructor-only budget keeps the real socket check fast:
			// 1.6s write time leaves 300ms work, 300ms cleanup and 1s response.
			server := httptest.NewUnstartedServer(nil)
			server.Config = newHTTPServer(&config.Config{HTTP: config.HTTPConfig{WriteTimeout: 1600 * time.Millisecond, ReadTimeout: readTimeout}}, t.Context(), httpDependencies{})
			server.Start()
			t.Cleanup(server.Close)
			connection, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = connection.Close() })
			started := time.Now()
			if _, err := io.WriteString(connection, "POST /api/v1/groups HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"name\":\""); err != nil {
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
	process, stopProcess := context.WithCancel(t.Context())
	defer stopProcess()
	started, draining, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	server := httptest.NewUnstartedServer(nil)
	server.Config = newHTTPServer(&config.Config{}, process, httpDependencies{})
	server.Config.RegisterOnShutdown(func() { close(draining) })
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/in-flight" {
			http.NotFound(w, r)
			return
		}
		close(started)
		select {
		case <-r.Context().Done():
			w.WriteHeader(http.StatusBadGateway)
		case <-release:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	server.Start()
	defer server.Close()
	finish := sync.OnceFunc(func() { close(release) })
	defer finish()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	get := func(path string) (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+path, nil)
		if err != nil {
			return 0, err
		}
		req.Close = true
		res, err := server.Client().Do(req)
		if err != nil {
			return 0, err
		}
		_ = res.Body.Close()
		return res.StatusCode, nil
	}
	result := make(chan int, 1)
	go func() {
		status, _ := get("/in-flight")
		result <- status
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("request did not reach the listener")
	}
	stopProcess()
	done := make(chan error, 1)
	go func() { done <- server.Config.Shutdown(ctx) }()
	select {
	case <-draining:
	case <-ctx.Done():
		t.Fatal("listener did not start draining")
	}
	if _, err := get("/new-work"); err == nil || ctx.Err() != nil {
		t.Fatalf("new connection during drain = %v, want immediate rejection", err)
	}
	finish()
	if status := <-result; status != http.StatusNoContent {
		t.Fatalf("in-flight request returned %d, want completion", status)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
