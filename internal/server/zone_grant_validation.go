package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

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
func (s *Service) ValidateZoneTargets(ctx context.Context, actor authz.Principal, role authz.Relation, environmentID uuid.UUID, targets []authz.ZoneTarget) (func(context.Context) (bool, error), error) {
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
		if err := s.authorizeEnvironmentManager(ctx, actor, role, environmentID); err != nil {
			return err
		}
		var err error
		records, _, err = s.store.ListServersByEnvironment(ctx, environmentID, serverIDs, 0, 0)
		if err != nil || len(records) != len(serverIDs) {
			return err
		}
		// A delete may have retired grants and lost its session while the
		// provider still serves the old zone. Do not grant a replacement
		// zone access based on that read. DNS edits remain independent.
		pending, err := s.store.PendingZoneDeletions(ctx, serverIDs)
		if err != nil {
			return err
		}
		for _, zone := range pending {
			if _, selected := byServer[zone.ServerID][zone.ZoneID]; selected {
				return ErrServerChanged
			}
		}
		seen := make(map[string]struct{}, len(records))
		for _, record := range records {
			if record.InvalidBinding || record.TargetKey == "" {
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

	configurations := make(map[uuid.UUID]db.ServerRecord, len(records))
	for _, record := range records {
		configurations[record.ID] = record
	}

	checks, checkContext := errgroup.WithContext(ctx)
	checks.SetLimit(maxConcurrentZoneChecks)
	for _, serverID := range serverIDs {
		for zoneID := range byServer[serverID] {
			checks.Go(func() error {
				if err := checkContext.Err(); err != nil {
					return err
				}
				cfg := configurations[serverID]
				var row db.ServerRecord
				return s.probe(checkContext, actor, cfg.ProviderID, func(ctx context.Context) error {
					if err := s.authorizeEnvironmentManager(ctx, actor, role, environmentID); err != nil {
						return err
					}
					current, err := s.serverRecord(ctx, environmentID, serverID)
					if err != nil {
						return err
					}
					if current.ProviderID != cfg.ProviderID || !current.ConfigurationUpdatedAt.Equal(cfg.ConfigurationUpdatedAt) {
						return ErrServerChanged
					}
					row = current
					return nil
				}, func() error {
					_, err := readMember(checkContext, s, row, uuid.Nil, func(_ uuid.UUID, client connector.Client) (struct{}, error) {
						return struct{}{}, client.CheckZoneExists(checkContext, zoneID)
					})
					if errors.Is(err, connector.ErrAuthentication) {
						s.InvalidateZoneReads(checkContext, serverID, "")
					}
					return err
				})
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
			if !exists || previous.TargetKey != record.TargetKey || !previous.ConfigurationUpdatedAt.Equal(record.ConfigurationUpdatedAt) {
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
