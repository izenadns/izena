package server

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

// ClientForMutation authorizes the server's operate permission before loading
// its encrypted credential or creating a network client.
func (s *Service) ClientForMutation(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID) (connector.ZoneMutator, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return nil, ErrServerInput
	}
	if err := s.authorizer.AuthorizeHidden(ctx, actor, authz.PermissionOperateServer, authz.Server(serverID.String())); err != nil {
		return nil, err
	}
	return s.clientForRecord(ctx, environmentID, serverID)
}

// GetZone binds the upstream read to the same path and role that authorized it.
func (s *Service) GetZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (Zone, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return Zone{}, ErrServerInput
	}
	role, err := s.authorizer.AuthorizeZoneRead(ctx, actor, environmentID.String(), authz.ZoneTarget{ServerID: serverID.String(), ZoneID: zoneID})
	if err != nil {
		return Zone{}, err
	}
	client, err := s.clientForRecord(ctx, environmentID, serverID)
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
		return result, nil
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
		return result, nil
	default:
		return Zone{}, connector.ErrMalformed
	}
}

func (s *Service) GetZoneMetadata(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (Zone, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return Zone{}, ErrServerInput
	}
	role, err := s.authorizer.AuthorizeZoneRead(ctx, actor, environmentID.String(), authz.ZoneTarget{ServerID: serverID.String(), ZoneID: zoneID})
	if err != nil {
		return Zone{}, err
	}
	client, err := s.clientForRecord(ctx, environmentID, serverID)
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

// GetCapabilities requires a whole-server role before contacting the upstream.
func (s *Service) GetCapabilities(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID) (connector.ServerCapabilities, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return connector.ServerCapabilities{}, ErrServerInput
	}
	scope, err := s.readScope(ctx, actor, environmentID)
	if err != nil {
		return connector.ServerCapabilities{}, err
	}
	if scope.serverRole(serverID.String()) == "" {
		return connector.ServerCapabilities{}, authz.ErrNotFound
	}
	client, err := s.clientForRecord(ctx, environmentID, serverID)
	if err != nil {
		return connector.ServerCapabilities{}, err
	}
	return client.Capabilities(ctx)
}

func (s *Service) GetDNSSEC(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.DNSSEC, error) {
	if err := s.authorizer.AuthorizeZone(ctx, actor, authz.PermissionViewZone, environmentID.String(), authz.ZoneTarget{ServerID: serverID.String(), ZoneID: zoneID}); err != nil {
		return connector.DNSSEC{}, err
	}
	client, err := s.clientForRecord(ctx, environmentID, serverID)
	if err != nil {
		return connector.DNSSEC{}, err
	}
	return client.GetDNSSEC(ctx, zoneID)
}

func (s *Service) ClientForZoneMutation(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.ZoneMutator, error) {
	if err := s.authorizer.AuthorizeZone(ctx, actor, authz.PermissionOperateZone, environmentID.String(), authz.ZoneTarget{ServerID: serverID.String(), ZoneID: zoneID}); err != nil {
		return nil, err
	}
	return s.clientForRecord(ctx, environmentID, serverID)
}

func (s *Service) ClientForZoneAdministration(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.ZoneMutator, error) {
	if err := s.authorizer.AuthorizeZone(ctx, actor, authz.PermissionManageZone, environmentID.String(), authz.ZoneTarget{ServerID: serverID.String(), ZoneID: zoneID}); err != nil {
		return nil, err
	}
	return s.clientForRecord(ctx, environmentID, serverID)
}

// ZoneRegistrations resolves the known registrations of one upstream server.
// The zone deletion caller has already authorized and resolved its client.
func (s *Service) ZoneRegistrations(ctx context.Context, environmentID, serverID uuid.UUID) ([]authz.ServerRegistration, error) {
	rows, err := s.store.ServerRegistrations(ctx, environmentID, serverID)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrServerNotFound
	}
	result := make([]authz.ServerRegistration, 0, len(rows))
	for _, row := range rows {
		result = append(result, authz.ServerRegistration{
			EnvironmentID: row.EnvironmentID.String(), ServerID: row.ID.String(),
		})
	}
	return result, nil
}

func (s *Service) clientForRecord(ctx context.Context, environmentID, serverID uuid.UUID) (connector.Client, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return nil, ErrServerInput
	}
	record, err := s.store.ServerByID(ctx, serverID)
	if errors.Is(err, db.ErrServerNotFound) {
		return nil, ErrServerNotFound
	}
	if err != nil {
		return nil, err
	}
	if record.EnvironmentID != environmentID {
		return nil, ErrServerNotFound
	}
	return s.clientFromRecord(record)
}

func (s *Service) clientFromRecord(record db.ServerRecord) (connector.Client, error) {
	credentials, err := s.decryptConnectionSecrets(record)
	if err != nil {
		return nil, err
	}
	return s.connect(record, credentials)
}

func (s *Service) connect(record db.ServerRecord, credentials map[string]string) (connector.Client, error) {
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

func (s *Service) GetZoneSettings(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.ZoneSettings, error) {
	if err := s.authorizer.AuthorizeZone(ctx, actor, authz.PermissionViewZone, environmentID.String(), authz.ZoneTarget{ServerID: serverID.String(), ZoneID: zoneID}); err != nil {
		return connector.ZoneSettings{}, err
	}
	client, err := s.clientForRecord(ctx, environmentID, serverID)
	if err != nil {
		return connector.ZoneSettings{}, err
	}
	settings, ok := client.(connector.ZoneSettingsOperations)
	if !ok {
		return connector.ZoneSettings{}, connector.ErrUnsupported
	}
	return settings.GetZoneSettings(ctx, zoneID)
}
