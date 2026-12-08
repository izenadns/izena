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

// PrepareZoneLifecycle checks environment ownership under the caller's mutation
// lock. The caller records audit intent and invokes the resolver under the same lock.
func (s *Service) PrepareZoneLifecycle(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID) (func(bool) (ZoneLifecycle, error), error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return nil, ErrServerInput
	}
	if err := s.authorizer.Authorize(ctx, actor, authz.RelationOwner, authz.Environment(environmentID)); err != nil {
		return nil, err
	}
	return func(includeRegistrations bool) (ZoneLifecycle, error) {
		record, err := s.serverRecord(ctx, environmentID, serverID)
		if err != nil {
			return ZoneLifecycle{}, err
		}
		client, err := s.clientFromRecord(record)
		result := ZoneLifecycle{Client: client}
		if err == nil && includeRegistrations {
			key := zoneGrantRevisionKey(record.ProviderID, record.TargetKey)
			result.InvalidateGrantValidation = func(ctx context.Context) error {
				return s.invalidateZoneGrantValidation(ctx, key)
			}
			result.Registrations, err = s.store.ServerRegistrationsByTarget(ctx, record.ProviderID, record.TargetKey)
			if err == nil && len(result.Registrations) == 0 {
				err = ErrServerNotFound
			}
		}
		return result, err
	}, nil
}

// GetZone binds the upstream read to the same path and role that authorized it.
func (s *Service) GetZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (Zone, error) {
	client, role, err := s.zoneReadClient(ctx, actor, environmentID, serverID, zoneID)
	if err != nil {
		return Zone{}, err
	}
	zone, err := client.GetZone(ctx, zoneID)
	if err != nil {
		return Zone{}, err
	}
	result := Zone{Zone: zone, Role: role}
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
	client, role, err := s.zoneReadClient(ctx, actor, environmentID, serverID, zoneID)
	if err != nil {
		return Zone{}, err
	}
	metadata, err := client.GetZoneMetadata(ctx, zoneID)
	if err != nil {
		return Zone{}, err
	}
	if metadata.ID != zoneID {
		return Zone{}, connector.ErrMalformed
	}
	return inventoryZone(metadata, role), nil
}

func (s *Service) zoneReadClient(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.ZoneReader, authz.Relation, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return nil, "", ErrServerInput
	}
	role, err := s.authorizer.AuthorizeZoneRead(ctx, actor, environmentID, authz.ZoneTarget{ServerID: serverID, ZoneID: zoneID})
	if err != nil {
		return nil, "", err
	}
	record, err := s.serverRecord(ctx, environmentID, serverID)
	if err != nil {
		return nil, "", err
	}
	client, err := s.clientFromRecord(record)
	return client, role, err
}

// GetCapabilities requires a whole-server role before contacting the upstream.
func (s *Service) GetCapabilities(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID) (connector.ServerCapabilities, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return connector.ServerCapabilities{}, ErrServerInput
	}
	record, err := s.authorizedRecord(ctx, actor, authz.RelationViewer, environmentID, serverID)
	if err != nil {
		return connector.ServerCapabilities{}, err
	}
	client, err := s.clientFromRecord(record)
	if err != nil {
		return connector.ServerCapabilities{}, err
	}
	return client.Capabilities(ctx)
}

func (s *Service) GetDNSSEC(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.DNSSEC, error) {
	client, err := s.authorizedZoneClient(ctx, actor, authz.RelationViewer, environmentID, serverID, zoneID)
	if err != nil {
		return connector.DNSSEC{}, err
	}
	return client.GetDNSSEC(ctx, zoneID)
}

func (s *Service) GetZoneSettings(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.ZoneSettings, error) {
	client, err := s.authorizedZoneClient(ctx, actor, authz.RelationViewer, environmentID, serverID, zoneID)
	if err != nil {
		return connector.ZoneSettings{}, err
	}
	settings, ok := client.(connector.ZoneSettingsOperations)
	if !ok {
		return connector.ZoneSettings{}, connector.ErrUnsupported
	}
	return settings.GetZoneSettings(ctx, zoneID)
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
