package server

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

// WriteTarget is valid only inside the authorized, locked operation.
type WriteTarget struct {
	Record                    db.ServerRecord
	ZoneKey, Binding          string
	Client                    func(db.ServerEndpoint) (connector.ZoneMutator, error)
	Registrations             []db.ServerRegistration
	InvalidateGrantValidation func(context.Context) error
}

// Admission is short. Wait for local capacity with no connection checked out,
// then reauthorize the actual registration inside the mutation lock.
func (s *Service) WithZoneWrite(ctx context.Context, actor authz.Principal, env, id uuid.UUID, zoneID string, role authz.Relation, run func(context.Context, WriteTarget) error) error {
	resource := authz.Item(env, authz.ResourceTarget{Parent: db.ServerParent(id), ItemID: zoneID})
	if role == authz.RelationOwner {
		resource = authz.Environment(env)
	}
	var record db.ServerRecord
	resolve := func(ctx context.Context) error {
		if err := s.authorizer.Authorize(ctx, actor, role, resource); err != nil {
			return err
		}
		var err error
		record, err = s.serverRecord(ctx, env, id)
		return err
	}
	if err := s.locker.WithResourceAccess(ctx, actor, resolve); err != nil {
		return err
	}
	initial := record
	release, err := s.acquire(ctx, s.slots[record.ProviderID].writes)
	if err != nil {
		return db.ErrDispatchBusy
	}
	defer release()
	var key string
	if zoneID != "" {
		key, err = ZoneKey(s.workKey, zoneID)
		if err != nil {
			return err
		}
	}
	lockKey := key
	if role == authz.RelationOwner {
		lockKey = ""
	}
	return s.store.LockDNS(ctx, id, lockKey, func(ctx context.Context) error {
		return s.locker.WithResourceAccess(ctx, actor, func(ctx context.Context) error {
			if err := resolve(ctx); err != nil {
				return err
			}
			if record.ProviderID != initial.ProviderID || !record.ConfigurationUpdatedAt.Equal(initial.ConfigurationUpdatedAt) {
				return ErrServerChanged
			}
			target := WriteTarget{Record: record, ZoneKey: key}
			if key != "" {
				stamp, _, err := s.store.ZoneState(ctx, id, key)
				if err != nil {
					return err
				}
				target.Binding, err = s.ZoneContext(record, zoneID, stamp)
				if err != nil {
					return err
				}
			}
			if role == authz.RelationOwner && zoneID != "" {
				// Delete grants on every alias of this storage.
				aliases, err := s.store.ServerRegistrationsByTarget(ctx, record.ProviderID, record.TargetKey)
				if err != nil {
					return err
				}
				if len(aliases) == 0 {
					return ErrServerNotFound
				}
				target.Registrations = aliases
				target.InvalidateGrantValidation = func(ctx context.Context) error {
					return s.invalidateZoneGrantValidation(ctx, zoneGrantRevisionKey(record.ProviderID, record.TargetKey))
				}
			}
			target.Client = func(endpoint db.ServerEndpoint) (connector.ZoneMutator, error) {
				return s.connect(record.ProviderID, endpoint)
			}
			return run(ctx, target)
		})
	})
}

// GetZone binds the upstream read to the same path and role that authorized it.
func (s *Service) GetZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string, allowCached bool) (Zone, error) {
	request := zoneRequest(actor, environmentID, serverID, zoneID)
	// An ordinary read can lose a cache hit, then two fills, and still
	// join a peer's refresh. A forced read can only replace its own fill.
	detail := zoneDetail{allowCached: allowCached}
	for attempt := 0; ; attempt++ {
		zone, err := s.browseZone(ctx, request, &detail)
		if !errors.Is(err, ErrServerChanged) || ctx.Err() != nil || attempt >= 3 || !allowCached && attempt > 0 {
			return zone, err
		}
	}
}

func loadZone(ctx context.Context, client connector.ZoneReader, zoneID string) (Zone, error) {
	zone, err := client.GetZone(ctx, zoneID)
	if err != nil {
		return Zone{}, err
	}
	result := Zone{Zone: zone}
	if zone.Capabilities == nil {
		return Zone{}, connector.ErrMalformed
	}
	switch zone.Capabilities.RecordModel {
	case connector.RecordModelRRsets:
	case connector.RecordModelIndividual:
		reader, ok := client.(connector.IndividualRecordOperations)
		if !ok {
			return Zone{}, connector.ErrMalformed
		}
		records, err := reader.ListRecords(ctx, zoneID)
		if err != nil {
			return Zone{}, err
		}
		result.Records = append([]connector.IndividualRecord{}, records...)
	default:
		return Zone{}, connector.ErrMalformed
	}
	if !result.RecordInventoryIncomplete {
		counts := ProjectZoneCounts(zone.Capabilities.RecordModel, result.RRsets, result.Records, result.PublishedRRsets)
		result.RecordCount = new(counts.RecordCount())
		result.RRsetCount = counts.RRsetCount()
	}
	return result, nil
}

func (s *Service) GetZoneMetadata(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (Zone, error) {
	return s.browseZone(ctx, zoneRequest(actor, environmentID, serverID, zoneID), nil)
}

func (s *Service) GetCapabilities(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID) (connector.ServerCapabilities, error) {
	return readClient(ctx, s, read{Actor: actor, Resource: authz.Parent(environmentID, db.ServerParent(serverID))}, func(ctx context.Context, c connector.Client) (connector.ServerCapabilities, error) {
		return c.Capabilities(ctx)
	})
}

func (s *Service) GetDNSSEC(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.DNSSEC, error) {
	return readClient(ctx, s, zoneRequest(actor, environmentID, serverID, zoneID), func(ctx context.Context, c connector.Client) (connector.DNSSEC, error) {
		return c.GetDNSSEC(ctx, zoneID)
	})
}

func (s *Service) GetZoneSettings(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.ZoneSettings, error) {
	return readClient(ctx, s, zoneRequest(actor, environmentID, serverID, zoneID), func(ctx context.Context, c connector.Client) (connector.ZoneSettings, error) {
		if settings, ok := c.(connector.ZoneSettingsOperations); ok {
			return settings.GetZoneSettings(ctx, zoneID)
		}
		return connector.ZoneSettings{}, connector.ErrUnsupported
	})
}

func (s *Service) serverRecord(ctx context.Context, environmentID, serverID uuid.UUID) (db.ServerRecord, error) {
	record, err := s.store.ServerByID(ctx, serverID)
	if err != nil {
		return db.ServerRecord{}, err
	}
	if record.EnvironmentID != environmentID {
		return db.ServerRecord{}, ErrServerNotFound
	}
	return record, nil
}

func (s *Service) authorizedRecord(ctx context.Context, actor authz.Principal, relation authz.Relation, environmentID, serverID uuid.UUID) (db.ServerRecord, error) {
	record, err := s.serverRecord(ctx, environmentID, serverID)
	if err != nil {
		return db.ServerRecord{}, err
	}
	if err := s.authorizer.AuthorizeHidden(ctx, actor, relation, authz.Parent(record.EnvironmentID, db.ServerParent(record.ID))); err != nil {
		return db.ServerRecord{}, err
	}
	return record, nil
}

func (s *Service) connect(providerID string, endpoint db.ServerEndpoint) (connector.Client, error) {
	if endpoint.InvalidBinding || endpoint.TargetKey == "" {
		return nil, errors.Join(ErrServerCredential, connector.ErrInvalidServerURL)
	}
	provider := s.registry.provider(providerID)
	if provider == nil {
		return nil, ErrServerCredential
	}
	credentials, err := s.decryptConnectionSecrets(providerID, endpoint)
	if err != nil {
		return nil, err
	}
	client, err := provider.Connect(connector.ConnectionConfig{
		ConnectionID: endpoint.ID.String(), Settings: endpoint.Settings, Secrets: credentials,
	})
	if err != nil || client == nil {
		return nil, errors.Join(ErrServerCredential, err)
	}
	return client, nil
}
