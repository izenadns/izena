package server

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/pdns"
)

// ClientForMutation authorizes the server's operate permission before loading
// its encrypted credential or creating a network client.
func (s *Service) ClientForMutation(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID) (pdns.ZoneMutator, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return nil, ErrServerInput
	}
	if err := s.authorizer.AuthorizeHidden(ctx, actor, authz.PermissionOperateServer, authz.Server(serverID.String())); err != nil {
		return nil, err
	}
	return s.clientForRecord(ctx, environmentID, serverID)
}

// GetZone binds the PowerDNS read to the same path and role that authorized it.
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
	return Zone{Zone: zone, Role: role}, nil
}

func (s *Service) GetDNSSEC(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (pdns.DNSSEC, error) {
	if err := s.authorizer.AuthorizeZone(ctx, actor, authz.PermissionViewZone, environmentID.String(), authz.ZoneTarget{ServerID: serverID.String(), ZoneID: zoneID}); err != nil {
		return pdns.DNSSEC{}, err
	}
	client, err := s.clientForRecord(ctx, environmentID, serverID)
	if err != nil {
		return pdns.DNSSEC{}, err
	}
	return client.GetDNSSEC(ctx, zoneID)
}

func (s *Service) ClientForZoneMutation(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (pdns.ZoneMutator, error) {
	if err := s.authorizer.AuthorizeZone(ctx, actor, authz.PermissionOperateZone, environmentID.String(), authz.ZoneTarget{ServerID: serverID.String(), ZoneID: zoneID}); err != nil {
		return nil, err
	}
	return s.clientForRecord(ctx, environmentID, serverID)
}

func (s *Service) ClientForZoneAdministration(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (pdns.ZoneMutator, error) {
	if err := s.authorizer.AuthorizeZone(ctx, actor, authz.PermissionManageZone, environmentID.String(), authz.ZoneTarget{ServerID: serverID.String(), ZoneID: zoneID}); err != nil {
		return nil, err
	}
	return s.clientForRecord(ctx, environmentID, serverID)
}

// ZoneRegistrations resolves the known registrations of one upstream server.
// The zone deletion caller has already authorized and resolved its client.
func (s *Service) ZoneRegistrations(ctx context.Context, environmentID, serverID uuid.UUID) ([]authz.ServerRegistration, error) {
	rows, err := s.store.PDNSServerRegistrations(ctx, environmentID, serverID)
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

func (s *Service) clientForRecord(ctx context.Context, environmentID, serverID uuid.UUID) (Client, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return nil, ErrServerInput
	}
	record, err := s.store.PDNSServerByID(ctx, serverID)
	if errors.Is(err, db.ErrPDNSServerNotFound) {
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

func (s *Service) clientFromRecord(record db.PDNSServerRecord) (Client, error) {
	apiKey, err := s.decryptAPIKey(record)
	if err != nil {
		return nil, err
	}
	client, err := s.clients.New(s.clientConfig(record, apiKey))
	if err != nil {
		return nil, errors.Join(ErrServerCredential, err)
	}
	return client, nil
}

func (s *Service) clientConfig(record db.PDNSServerRecord, apiKey string) pdns.Config {
	return pdns.Config{
		ConnectionID: record.ID.String(),
		BaseURL:      record.BaseURL, ServerID: record.ServerID, APIKey: apiKey,
		CABundlePEM: dereferenceString(record.CABundlePEM),
		Timeout:     s.clientTimeout, ActionTimeout: s.actionTimeout,
		MaxIdleConns: s.maxIdleConns, MaxIdleConnsPerHost: s.maxIdlePerHost,
	}
}
