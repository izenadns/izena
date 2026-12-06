package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"

	"github.com/izenadns/izena/internal/config"
)

// metricsServer serves the Prometheus exposition on its own listener, so the
// application's ingress never routes to it.
type metricsServer struct {
	server    *http.Server
	listener  net.Listener
	serveDone chan struct{}
}

func newMetricsServer(address string, handler http.Handler, cfg config.HTTPConfig) *metricsServer {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", handler)
	return &metricsServer{server: &http.Server{
		Addr:              address,
		Handler:           mux,
		ErrorLog:          log.New(serverErrorLog{slog.Default()}, "", 0),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
	}}
}

func (s *metricsServer) Start(ctx context.Context) error {
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", s.server.Addr)
	if err != nil {
		return fmt.Errorf("listen for metrics: %w", err)
	}
	s.listener = listener
	s.serveDone = make(chan struct{})
	go func() {
		defer close(s.serveDone)
		if err := s.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Default().Error("metrics server stopped", "code", "metrics_server_failed")
		}
	}()
	return nil
}

func (s *metricsServer) Close(ctx context.Context) error {
	if s.listener == nil {
		return nil
	}
	err := s.server.Shutdown(ctx)
	if err != nil {
		err = errors.Join(err, s.server.Close())
	}
	// Shutdown may run before Serve registers the listener. In that case
	// Serve closes it as soon as it observes the shutdown flag.
	select {
	case <-s.serveDone:
		return err
	case <-ctx.Done():
		_ = s.listener.Close()
		return errors.Join(err, ctx.Err())
	}
}
