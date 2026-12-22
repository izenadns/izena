package server

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

// Admit requests before taking a database lock.
type providerSlots struct {
	reads, writes chan struct{}
}

func MutationSlots(capacity int) int { return max(1, min(2, capacity)) }

func (s *Service) acquire(ctx context.Context, slots chan struct{}) (func(), error) {
	if slots == nil {
		return nil, ErrInvalidServer
	}
	select {
	case s.pending <- struct{}{}:
	default:
		return nil, errors.New("local provider capacity exhausted")
	}
	select {
	case slots <- struct{}{}:
		return func() { <-slots; <-s.pending }, nil
	case <-ctx.Done():
		<-s.pending
		return nil, ctx.Err()
	}
}

type read struct {
	Kind, Provider, ZoneID  string
	Actor                   authz.Principal
	EnvironmentID, ServerID uuid.UUID
	Page                    connector.PageInput
	Configuration           int64
	Scope                   string
}

// Reject an authorization or registration change while reading the provider.
func (s *Service) readAccess(ctx context.Context, r *read) (db.ServerRecord, readScope, error) {
	var row db.ServerRecord
	var scope readScope
	var err error
	a, env, id := r.Actor, r.EnvironmentID, r.ServerID
	if env == uuid.Nil || id == uuid.Nil {
		return row, scope, ErrServerInput
	}
	switch r.Kind {
	case "zones":
		row, scope, err = s.readServer(ctx, a, env, id)
	case "capabilities":
		row, err = s.authorizedRecord(ctx, a, authz.RelationViewer, env, id)
	case "zone", "metadata", "dnssec", "settings":
		target := authz.ZoneTarget{ServerID: id, ZoneID: r.ZoneID}
		if r.Kind == "zone" || r.Kind == "metadata" {
			scope.role, err = s.authorizer.AuthorizeZoneRead(ctx, a, env, target)
		} else {
			err = s.authorizer.Authorize(ctx, a, authz.RelationViewer, authz.Zone(env, target))
		}
		if err == nil {
			row, err = s.serverRecord(ctx, env, id)
		}
	default:
		return row, scope, ErrServerInput
	}
	if err != nil {
		return row, scope, err
	}
	states, err := s.store.LoadStates(ctx, zoneGrantRevisionKey(row.ProviderID, row.TargetKey))
	if err != nil {
		return row, scope, err
	}
	revision, err := s.scopeRevision(a, row, scope, scope.overrides()[id], states)
	if err != nil {
		return row, scope, err
	}
	if r.Provider == "" {
		r.Provider, r.Configuration, r.Scope = row.ProviderID, row.ConfigurationUpdatedAt.UnixMicro(), revision
	} else if r.Provider != row.ProviderID || r.Configuration != row.ConfigurationUpdatedAt.UnixMicro() || r.Scope != revision {
		return row, scope, authz.ErrNotFound
	}
	return row, scope, nil
}

func (s *Service) recheckRead(ctx context.Context, r *read) (row db.ServerRecord, scope readScope, err error) {
	err = s.locker.WithDNSAccess(ctx, r.Actor, func(ctx context.Context) error {
		var err error
		row, scope, err = s.readAccess(ctx, r)
		return err
	})
	return
}

func browse[T any](ctx context.Context, s *Service, r read) (T, error) {
	var zero T
	_, _, err := s.readAccess(ctx, &r)
	if err != nil {
		return zero, err
	}
	value, err := s.liveRead(ctx, r)

	if page, ok := value.(ZonePage); ok && err == nil && len(page.Items) != 0 {
		if _, _, check := s.recheckRead(ctx, &r); check != nil {
			return zero, check
		}
		s.observations.AddZoneCounts(ctx, r.EnvironmentID, r.ServerID, page.Items)
	}
	_, _, check := s.recheckRead(ctx, &r)
	if check != nil {
		return zero, check
	}
	if err != nil {
		return zero, err
	}
	result, ok := value.(T)
	if !ok {
		return zero, connector.ErrMalformed
	}
	return result, nil
}

func (s *Service) liveRead(ctx context.Context, r read) (any, error) {
	release, err := s.acquire(ctx, s.slots[r.Provider].reads)
	if err != nil {
		return nil, err
	}
	defer release()
	row, scope, err := s.recheckRead(ctx, &r)
	if err != nil {
		return nil, err
	}
	client, err := s.clientFromRecord(row)
	if err != nil {
		return nil, err
	}
	switch r.Kind {
	case "zones":
		return scope.listZones(ctx, client, row.ID, r.Page)
	case "zone":
		zone, err := loadZone(ctx, client, scope.role, r.ZoneID)
		if err != nil {
			return nil, err
		}
		if zone.ID != r.ZoneID {
			return nil, connector.ErrMalformed
		}
		zone.ZoneContext, err = s.ZoneContext(row, r.ZoneID)
		return zone, err
	case "metadata":
		metadata, err := client.GetZoneMetadata(ctx, r.ZoneID)
		if err == nil && metadata.ID != r.ZoneID {
			return nil, connector.ErrMalformed
		}
		return inventoryZone(metadata, scope.role), err
	case "capabilities":
		return client.Capabilities(ctx)
	case "dnssec":
		return client.GetDNSSEC(ctx, r.ZoneID)
	case "settings":
		if settings, ok := client.(connector.ZoneSettingsOperations); ok {
			return settings.GetZoneSettings(ctx, r.ZoneID)
		}
		return nil, connector.ErrUnsupported
	}
	return nil, ErrServerInput
}

func (s *Service) testConnection(ctx context.Context, row db.ServerRecord) (TestResult, error) {
	release, err := s.acquire(ctx, s.slots[row.ProviderID].reads)
	if err != nil {
		return TestResult{}, err
	}
	defer release()
	secrets, err := s.decryptConnectionSecrets(row)
	if err != nil {
		return TestResult{}, err
	}
	result := s.probeRecord(ctx, row, secrets, 0)
	if result.Deferred != nil {
		return TestResult{}, result.Deferred
	}
	return result, nil
}
