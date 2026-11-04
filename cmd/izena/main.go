package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/izenadns/izena/internal/app"
	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/buildinfo"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/observability"
)

func main() {
	os.Exit(run())
}

func run() int {
	showVersion := flag.Bool("version", false, "print build metadata and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(buildinfo.Current())
		return 0
	}

	cfg, err := config.Load()
	if err != nil {
		observability.LogStartupFailure(slog.Default(), observability.StartupConfig)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger := newLogger(cfg.Logging)
	slog.SetDefault(logger)
	if cfg.DevMode {
		logger.Warn("development mode is enabled; do not use this configuration in production")
	}
	info := buildinfo.Current()
	logger.Info("starting izena", "version", info.Version, "commit", info.Commit, "build_date", info.BuildDate, "addr", cfg.HTTP.Addr)
	var metrics *observability.Metrics
	if cfg.Metrics.Enabled {
		metrics = observability.NewMetrics(info)
	}
	tracing, err := observability.NewTracing(ctx, cfg.Tracing)
	if err != nil {
		observability.LogStartupFailure(logger, observability.StartupConfig)
		return 1
	}
	dependencies, err := newDependencies(cfg, ctx, metrics, tracing)
	if err != nil {
		observability.LogStartupFailure(logger, startupCode(err))
		shutdownContext, cancel := context.WithTimeout(context.Background(), cfg.HTTP.ShutdownTimeout)
		defer cancel()
		if shutdownErr := tracing.Shutdown(shutdownContext); shutdownErr != nil {
			logger.Error("tracing shutdown failed", "code", "tracing_shutdown_failed")
		}
		return 1
	}
	if err := app.Run(ctx, *cfg, dependencies); err != nil {
		observability.LogStartupFailure(logger, startupCode(err))
		return 1
	}
	return 0
}

func startupCode(err error) observability.StartupCode {
	switch {
	case errors.Is(err, config.ErrMissing), errors.Is(err, config.ErrInvalid), errors.Is(err, config.ErrUnreadable), errors.Is(err, config.ErrConflict):
		return observability.StartupConfig
	case errors.Is(err, db.ErrInvalidURL), errors.Is(err, db.ErrInvalidConfig), errors.Is(err, db.ErrStartup), errors.Is(err, db.ErrClosed), errors.Is(err, db.ErrQuery), errors.Is(err, db.ErrInvalidLock), errors.Is(err, migrations.ErrNoPool), errors.Is(err, migrations.ErrMigration), errors.Is(err, migrations.ErrFutureSchema):
		return observability.StartupDatabase
	case errors.Is(err, dex.ErrClientConflict):
		return observability.StartupConflict
	case errors.Is(err, identity.ErrPasswordUnavailable), errors.Is(err, dex.ErrInvalidDatabaseURL), errors.Is(err, dex.ErrStorageUnavailable), errors.Is(err, dex.ErrStorageStartup), errors.Is(err, dex.ErrStorageClosed), errors.Is(err, dex.ErrIssuerUnavailable), errors.Is(err, dex.ErrIssuerStartup):
		return observability.StartupDex
	case errors.Is(err, authz.ErrInvalidDatabaseURL), errors.Is(err, authz.ErrMigration), errors.Is(err, authz.ErrUnavailable), errors.Is(err, authz.ErrBootstrap), errors.Is(err, authz.ErrStateNotFound), errors.Is(err, authz.ErrModelMismatch):
		if errors.Is(err, authz.ErrStateNotFound) || errors.Is(err, authz.ErrModelMismatch) {
			return observability.StartupConflict
		}
		return observability.StartupOpenFGA

	case errors.Is(err, identity.ErrBootstrapRequired), errors.Is(err, identity.ErrBootstrapConflict):
		return observability.StartupConflict
	case errors.Is(err, identity.ErrBootstrapFailed):
		return observability.StartupBootstrap
	case errors.Is(err, identity.ErrBootstrapCompletion):
		return observability.StartupCompletion
	default:
		return observability.StartupFailure
	}
}

func newLogger(cfg config.LoggingConfig) *slog.Logger {
	level := slog.LevelInfo
	switch cfg.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	options := &slog.HandlerOptions{AddSource: cfg.Source, Level: level}
	var handler slog.Handler
	if cfg.Format == "text" {
		handler = slog.NewTextHandler(os.Stderr, options)
	} else {
		handler = slog.NewJSONHandler(os.Stderr, options)
	}
	return slog.New(observability.NewContextHandler(handler))
}
