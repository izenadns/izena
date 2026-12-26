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

// RefreshBindings revalidates persisted endpoints without changing storage identities.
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
				if len(record.Members) > 0 {
					changed := false
					for i, m := range record.Members {
						prepared, err := provider.PrepareSettings(ctx, m.Settings)
						if m.InvalidBinding {
							continue
						}
						if err != nil || !provider.Describe().SharedStorage || m.TargetKey != prepared.TargetKey || !maps.Equal(m.Settings, prepared.Settings) {
							record.Members[i].InvalidBinding = true
							record.Members[i].LastTestCode = stringPointer("invalid_server")
							record.Members[i].LastTestStatus = stringPointer("failed")
							changed = true
						}
					}
					if changed {
						updated[record.ID] = db.ServerBinding{ExpectedTargetKey: record.TargetKey, Members: record.Members}
					}
					continue
				}
				if record.InvalidBinding {
					continue
				}
				prepared, err := provider.PrepareSettings(ctx, record.Settings)
				// Never move permissions and transfer listeners to a new store on startup.
				if errors.Is(err, connector.ErrInvalidServerURL) || err == nil && record.TargetKey != prepared.TargetKey {
					if record.TargetKey != "" {
						updated[record.ID] = db.ServerBinding{ExpectedTargetKey: record.TargetKey, Invalid: true}
					}
					continue
				}
				if err != nil || prepared.TargetKey == "" || prepared.Settings == nil {
					return ErrServerInput
				}
				if !maps.Equal(record.Settings, prepared.Settings) {
					updated[record.ID] = db.ServerBinding{ExpectedTargetKey: record.TargetKey, Settings: prepared.Settings}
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
