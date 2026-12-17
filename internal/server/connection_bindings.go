package server

import (
	"context"
	"errors"
	"maps"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

type bindingStore interface {
	locking.Locker
	ListServerBatch(context.Context, uuid.UUID, int) ([]db.ServerRecord, error)
	UpdateServerBindings(context.Context, map[uuid.UUID]db.ServerBinding) error
}

// RefreshBindings applies the current connector settings and identities to rows
// stored by earlier builds before serving requests.
func (r *Registry) RefreshBindings(ctx context.Context, store bindingStore) error {
	const batchSize = 128
	return store.Lock(ctx, func(ctx context.Context) error {
		updated := make(map[uuid.UUID]db.ServerBinding)
		cursor := uuid.Nil
		for {
			records, err := store.ListServerBatch(ctx, cursor, batchSize)
			if err != nil {
				return err
			}
			for _, record := range records {
				provider := r.provider(record.ProviderID)
				if provider == nil {
					continue
				}
				prepared, err := provider.PrepareSettings(ctx, record.Settings)
				if errors.Is(err, connector.ErrInvalidServerURL) {
					if record.TargetKey != "" {
						updated[record.ID] = db.ServerBinding{Settings: record.Settings}
					}
					continue
				}
				if err != nil || prepared.TargetKey == "" || prepared.Settings == nil {
					return ErrServerInput
				}
				if record.TargetKey != prepared.TargetKey || !maps.Equal(record.Settings, prepared.Settings) {
					updated[record.ID] = db.ServerBinding{TargetKey: prepared.TargetKey, Settings: prepared.Settings}
				}
			}
			if len(records) < batchSize {
				break
			}
			cursor = records[len(records)-1].ID
		}
		if len(updated) == 0 {
			return nil
		}
		return store.UpdateServerBindings(ctx, updated)
	})
}
