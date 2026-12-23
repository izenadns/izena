package server

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type ZoneLifecycle struct {
	Client                    connector.ZoneMutator
	Registrations             []db.ServerRegistration
	InvalidateGrantValidation func(context.Context) error
}

// PrepareZoneLifecycle checks ownership before looking up the registration.
// Deletion also retires grants for aliases of the same upstream target.
func (s *Service) PrepareZoneLifecycle(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, deleting bool) (ZoneLifecycle, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return ZoneLifecycle{}, ErrServerInput
	}
	if err := s.authorizer.Authorize(ctx, actor, authz.RelationOwner, authz.Environment(environmentID)); err != nil {
		return ZoneLifecycle{}, err
	}
	record, err := s.serverRecord(ctx, environmentID, serverID)
	if err != nil {
		return ZoneLifecycle{}, err
	}
	client, err := s.clientFromRecord(record)
	if err != nil {
		return ZoneLifecycle{}, err
	}
	result := ZoneLifecycle{Client: client}
	if !deleting {
		return result, nil
	}
	result.Registrations, err = s.store.ServerRegistrationsByTarget(ctx, record.ProviderID, record.TargetKey)
	if err != nil {
		return ZoneLifecycle{}, err
	}
	if len(result.Registrations) == 0 {
		return ZoneLifecycle{}, ErrServerNotFound
	}
	key := zoneGrantRevisionKey(record.ProviderID, record.TargetKey)
	result.InvalidateGrantValidation = func(ctx context.Context) error {
		return s.invalidateZoneGrantValidation(ctx, key)
	}
	return result, nil
}

// GetZone binds the upstream read to the same path and role that authorized it.
func (s *Service) GetZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string, allowCached bool) (Zone, error) {
	read := read{Kind: "zone", AllowCached: allowCached, Actor: actor, EnvironmentID: environmentID, ServerID: serverID, ZoneID: zoneID}
	zone, err := browse[Zone](ctx, s, read)
	// A hit can expire or be superseded during the final access check.
	// Join the replacement once, under the original request deadline.
	if allowCached && errors.Is(err, ErrServerChanged) && ctx.Err() == nil {
		return browse[Zone](ctx, s, read)
	}
	return zone, err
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
		result.RecordCount = &counts.RecordCount
		result.RRsetCount = counts.RRsetCount
	}
	return result, nil
}

func (s *Service) GetZoneMetadata(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (Zone, error) {
	return browse[Zone](ctx, s, read{Kind: "metadata", Actor: actor, EnvironmentID: environmentID, ServerID: serverID, ZoneID: zoneID})
}

func (s *Service) GetCapabilities(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID) (connector.ServerCapabilities, error) {
	return browse[connector.ServerCapabilities](ctx, s, read{Kind: "capabilities", Actor: actor, EnvironmentID: environmentID, ServerID: serverID})
}

func (s *Service) GetDNSSEC(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.DNSSEC, error) {
	return browse[connector.DNSSEC](ctx, s, read{Kind: "dnssec", Actor: actor, EnvironmentID: environmentID, ServerID: serverID, ZoneID: zoneID})
}

func (s *Service) GetZoneSettings(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.ZoneSettings, error) {
	return browse[connector.ZoneSettings](ctx, s, read{Kind: "settings", Actor: actor, EnvironmentID: environmentID, ServerID: serverID, ZoneID: zoneID})
}

func (s *Service) ClientForZoneMutation(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.ZoneMutator, error) {
	return s.authorizedZoneClient(ctx, actor, authz.RelationOperator, environmentID, serverID, zoneID)
}

func (s *Service) ClientForZoneAdministration(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.ZoneMutator, error) {
	return s.authorizedZoneClient(ctx, actor, authz.RelationAdmin, environmentID, serverID, zoneID)
}

func (s *Service) authorizedZoneClient(ctx context.Context, actor authz.Principal, relation authz.Relation, environmentID, serverID uuid.UUID, zoneID string) (connector.Client, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return nil, ErrServerInput
	}
	resource := authz.Zone(environmentID, authz.ZoneTarget{ServerID: serverID, ZoneID: zoneID})
	if err := s.authorizer.Authorize(ctx, actor, relation, resource); err != nil {
		return nil, err
	}
	record, err := s.serverRecord(ctx, environmentID, serverID)
	if err != nil {
		return nil, err
	}
	return s.clientFromRecord(record)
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
	if err := s.authorizer.AuthorizeHidden(ctx, actor, relation, authz.Server(record.EnvironmentID, record.ID)); err != nil {
		return db.ServerRecord{}, err
	}
	return record, nil
}

func (s *Service) clientFromRecord(record db.ServerRecord) (connector.Client, error) {
	credentials, err := s.decryptConnectionSecrets(record)
	if err != nil {
		return nil, err
	}
	return s.connect(record, credentials)
}

func (s *Service) connect(record db.ServerRecord, credentials map[string]string) (connector.Client, error) {
	if record.TargetKey == "" {
		return nil, errors.Join(ErrServerCredential, connector.ErrInvalidServerURL)
	}
	provider := s.registry.provider(record.ProviderID)
	if provider == nil {
		return nil, ErrServerCredential
	}
	client, err := provider.Connect(connector.ConnectionConfig{
		ConnectionID: record.ID.String(), Settings: record.Settings, Secrets: credentials,
	})
	if err != nil || client == nil {
		return nil, errors.Join(ErrServerCredential, err)
	}
	return client, nil
}

// WriteTarget identifies the authorized registration under the mutation lock.
type WriteTarget struct {
	Record  db.ServerRecord
	Binding string
	ZoneKey string
}

// Admission is short. Wait for local capacity with no connection checked out,
// then reauthorize the actual registration inside the mutation lock.
func (s *Service) WithZoneWrite(ctx context.Context, actor authz.Principal, env, id uuid.UUID, zoneID string, role authz.Relation, run func(context.Context, WriteTarget) error) error {
	resource := authz.Zone(env, authz.ZoneTarget{ServerID: id, ZoneID: zoneID})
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
	if err := s.locker.WithDNSAccess(ctx, actor, resolve); err != nil {
		return err
	}
	initial := record
	release, err := s.acquire(ctx, s.slots[record.ProviderID].writes)
	if err != nil {
		return db.ErrDispatchBusy
	}
	defer release()
	locked := func(ctx context.Context) error {
		return s.locker.WithDNSAccess(ctx, actor, func(ctx context.Context) error {
			if err := resolve(ctx); err != nil {
				return err
			}
			if record.ProviderID != initial.ProviderID || !record.ConfigurationUpdatedAt.Equal(initial.ConfigurationUpdatedAt) {
				return ErrServerChanged
			}
			target := WriteTarget{Record: record}
			if zoneID != "" {
				var err error
				target.Binding, err = s.ZoneContext(record, zoneID)
				if err != nil {
					return err
				}
				target.ZoneKey, err = s.zoneKey(zoneID)
				if err != nil {
					return err
				}
			}
			return run(ctx, target)
		})
	}
	return s.store.LockDNS(ctx, id, role == authz.RelationOwner, locked)
}
