package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"golang.org/x/sync/errgroup"
)

const maxConcurrentZoneChecks = 4

// ValidateZoneTargets authorizes and reads connection revisions under the
// mutation lock, then checks the submitted zone IDs outside it. A nil check
// means a target was missing. Call the returned check under the mutation lock
// before applying the grant.
func (s *Service) ValidateZoneTargets(ctx context.Context, environmentID uuid.UUID, targets []authz.ZoneTarget, authorize func(context.Context) error) (func(context.Context) (bool, error), error) {
	if environmentID == uuid.Nil || len(targets) == 0 || len(targets) > 100 {
		return nil, ErrServerInput
	}
	byServer := make(map[uuid.UUID]map[string]struct{})
	serverIDs := make([]uuid.UUID, 0)
	for _, target := range targets {
		if !target.Valid() {
			return nil, ErrServerInput
		}
		if byServer[target.ServerID] == nil {
			byServer[target.ServerID] = make(map[string]struct{})
			serverIDs = append(serverIDs, target.ServerID)
		}
		byServer[target.ServerID][target.ZoneID] = struct{}{}
	}

	var records []db.ServerRecord
	var revisionKeys []string
	var revisions map[string][]byte
	err := s.locker.Lock(ctx, func(ctx context.Context) error {
		if err := authorize(ctx); err != nil {
			return err
		}
		var err error
		records, _, err = s.store.ListServersByEnvironment(ctx, environmentID, serverIDs, 0, 0)
		if err != nil || len(records) != len(serverIDs) {
			return err
		}
		seen := make(map[string]struct{}, len(records))
		for _, record := range records {
			if record.TargetKey == "" {
				return connector.ErrInvalidServerURL
			}
			key := zoneGrantRevisionKey(record.ProviderID, record.TargetKey)
			if _, exists := seen[key]; !exists {
				revisionKeys = append(revisionKeys, key)
				seen[key] = struct{}{}
			}
		}
		revisions, err = s.store.LoadStates(ctx, revisionKeys...)
		return err
	})
	if errors.Is(err, connector.ErrInvalidServerURL) {
		return nil, nil
	}
	if err != nil || len(records) != len(serverIDs) {
		return nil, err
	}

	type connectionRevision struct {
		targetKey string
		updatedAt time.Time
	}
	configurations := make(map[uuid.UUID]connectionRevision, len(records))
	clients := make(map[uuid.UUID]connector.Client, len(records))
	for _, record := range records {
		client, err := s.clientFromRecord(record)
		if err != nil {
			return nil, err
		}
		configurations[record.ID] = connectionRevision{targetKey: record.TargetKey, updatedAt: record.ConfigurationUpdatedAt}
		clients[record.ID] = client
	}

	checks, checkContext := errgroup.WithContext(ctx)
	checks.SetLimit(maxConcurrentZoneChecks)
	for _, serverID := range serverIDs {
		for zoneID := range byServer[serverID] {
			checks.Go(func() error {
				if err := checkContext.Err(); err != nil {
					return err
				}
				return clients[serverID].CheckZoneExists(checkContext, zoneID)
			})
		}
	}
	if err := checks.Wait(); err != nil {
		if errors.Is(err, connector.ErrNotFound) || errors.Is(err, connector.ErrValidation) {
			return nil, nil
		}
		return nil, err
	}

	return func(ctx context.Context) (bool, error) {
		states, err := s.store.LoadStates(ctx, revisionKeys...)
		if err != nil {
			return false, err
		}
		for _, key := range revisionKeys {
			if !bytes.Equal(revisions[key], states[key]) {
				return false, nil
			}
		}
		current, _, err := s.store.ListServersByEnvironment(ctx, environmentID, serverIDs, 0, 0)
		if err != nil || len(current) != len(configurations) {
			return false, err
		}
		for _, record := range current {
			previous, exists := configurations[record.ID]
			if !exists || previous.targetKey != record.TargetKey || !previous.updatedAt.Equal(record.ConfigurationUpdatedAt) {
				return false, nil
			}
		}
		return true, nil
	}, nil
}

func zoneGrantRevisionKey(providerID, targetKey string) string {
	// Registrations for the same upstream share a revision regardless of environment.
	return fmt.Sprintf("zone_grant_validation_revision:%x", sha256.Sum256([]byte(providerID+"\x00"+targetKey)))
}

func (s *Service) invalidateZoneGrantValidation(ctx context.Context, key string) error {
	revision, err := uuid.NewRandom()
	if err != nil {
		return err
	}
	return s.store.SaveState(ctx, key, revision[:])
}
