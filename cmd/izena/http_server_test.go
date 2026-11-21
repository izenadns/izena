package main

import (
	"bufio"
	"context"
	"errors"
	"io"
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

func TestMetricsRequireExplicitOptIn(t *testing.T) {
	for _, test := range []struct {
		name    string
		enabled bool
		status  int
	}{
		{name: "default", status: http.StatusNotFound},
		{name: "explicit opt-in", enabled: true, status: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{Metrics: config.MetricsConfig{Enabled: test.enabled}}
			metrics := observability.NewMetrics(buildinfo.Current())
			metrics.ObserveDNSProvider("powerdns-authoritative", "GET zones", "2xx", time.Millisecond)
			handler := newHTTPServer(cfg, context.Background(), httpDependencies{Metrics: metrics}).Handler
			for _, path := range []string{"/metrics", "/metrics/unknown"} {
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil))
				want := test.status
				if path != "/metrics" {
					want = http.StatusNotFound
				}
				if response.Code != want || strings.Contains(response.Body.String(), "<!doctype html>") {
					t.Fatalf("GET %s: status %d, want %d without SPA fallback", path, response.Code, want)
				}
				if want == http.StatusOK && !strings.Contains(response.Body.String(), "izena_build_info") {
					t.Fatal("explicit metrics opt-in did not expose the registry")
				}
				if want == http.StatusOK && !strings.Contains(response.Body.String(), `izena_dns_provider_requests_total{operation="GET zones",provider="powerdns-authoritative",status_class="2xx"} 1`) {
					t.Fatal("metrics endpoint did not expose the shared PowerDNS observations")
				}
			}
		})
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
