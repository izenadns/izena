package dex

import (
	"context"
	"log/slog"
)

// Dex fields can contain provider response bodies and credentials. Emit only
// the reviewed messages below and discard attributes originating in Dex.
type identityLogBoundary struct{ slog.Handler }

func identityLogger(target *slog.Logger) *slog.Logger {
	return slog.New(identityLogBoundary{target.With("component", "dex").Handler()})
}

func (h identityLogBoundary) Handle(ctx context.Context, record slog.Record) error {
	switch record.Message {
	case "rotating signing keys", "keys rotated", "failed to rotate keys", "failed to parse provider metadata", "garbage collection failed":
		if ctx.Err() == nil {
			return h.Handler.Handle(ctx, slog.NewRecord(record.Time, record.Level, record.Message, record.PC))
		}
	}
	return nil
}
func (h identityLogBoundary) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h identityLogBoundary) WithGroup(string) slog.Handler      { return h }
