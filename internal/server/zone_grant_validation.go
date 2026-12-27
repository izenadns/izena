package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"golang.org/x/sync/errgroup"
)

const maxConcurrentZoneChecks = 4

// PrepareTargets captures the connection settings and revision for the selected
// zones after the access service has authorized the actor under its lock.
func (s *Service) PrepareTargets(ctx context.Context, actor authz.Principal, role authz.Relation, environmentID uuid.UUID, targets []authz.ResourceTarget) (access.TargetValidation, error) {
	byServer := make(map[uuid.UUID]map[string]struct{})
	serverIDs := make([]uuid.UUID, 0)
	for _, target := range targets {
		if target.Parent.Kind != db.ServerKind {
			return access.TargetValidation{}, access.ErrInvalid
		}
		if byServer[target.Parent.ID] == nil {
			byServer[target.Parent.ID] = make(map[string]struct{})
			serverIDs = append(serverIDs, target.Parent.ID)
		}
		byServer[target.Parent.ID][target.ItemID] = struct{}{}
	}

	records, _, err := s.store.ListServersByEnvironment(ctx, environmentID, serverIDs, 0, 0)
	if err != nil {
		return access.TargetValidation{}, err
	}
	if len(records) != len(serverIDs) {
		return access.TargetValidation{}, access.ErrInvalid
	}
	// A delete may have retired grants and lost its session while the
	// provider still serves the old zone. Do not grant a replacement
	// zone access based on that read. DNS edits remain independent.
	pending, err := s.store.PendingZoneDeletions(ctx, serverIDs)
	if err != nil {
		return access.TargetValidation{}, err
	}
	for _, zone := range pending {
		if _, selected := byServer[zone.ServerID][zone.ZoneID]; selected {
			return access.TargetValidation{}, access.ErrTargetsChanged
		}
	}
	var revisionKeys []string
	seen := make(map[string]struct{}, len(records))
	for _, record := range records {
		if record.InvalidBinding || record.TargetKey == "" {
			return access.TargetValidation{}, access.ErrInvalid
		}
		key := zoneGrantRevisionKey(record.ProviderID, record.TargetKey)
		if _, exists := seen[key]; !exists {
			revisionKeys = append(revisionKeys, key)
			seen[key] = struct{}{}
		}
	}
	revisions, err := s.store.LoadStates(ctx, revisionKeys...)
	if err != nil {
		return access.TargetValidation{}, err
	}
	configurations := make(map[uuid.UUID]db.ServerRecord, len(records))
	for _, record := range records {
		configurations[record.ID] = record
	}

	validate := func(ctx context.Context) (bool, error) {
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
				return false, nil
			}
			if errors.Is(err, ErrServerChanged) || errors.Is(err, ErrServerNotFound) {
				return false, access.ErrTargetsChanged
			}
			return false, err
		}
		return true, nil
	}
	checkCurrent := func(ctx context.Context) (bool, error) {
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
	}
	return access.TargetValidation{Validate: validate, Current: checkCurrent}, nil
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
