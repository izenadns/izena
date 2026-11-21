package db

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var (
	ErrInvalidServer  = errors.New("invalid DNS connection persistence input")
	ErrServerNotFound = errors.New("DNS connection not found")
	ErrServerConflict = errors.New("DNS connection conflicts with existing state")
	ErrServerChanged  = errors.New("DNS connection changed while update was running")
)

// ServerRecord is the application-owned persistence representation.
// Provider secrets are stored as encrypted envelopes.
type ServerRecord struct {
	ID                     uuid.UUID
	EnvironmentID          uuid.UUID
	Name                   string
	ProviderID             string
	TargetKey              string
	Settings               map[string]string
	EncryptedSecrets       map[string]ServerSecret
	DiscoveredDaemonType   *string
	DiscoveredVersion      *string
	LastTestStatus         *string
	LastTestCode           *string
	LastTestedAt           *time.Time
	CreatedAt              time.Time
	UpdatedAt              time.Time
	ConfigurationUpdatedAt time.Time
}

// ServerSecret stores one encrypted connection field.
type ServerSecret struct {
	Version    uint8  `json:"version"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

type ServerRegistration struct {
	ID            uuid.UUID
	EnvironmentID uuid.UUID
}

// ServerDiagnosticsRevision guards connection configuration, and optionally
// the observed diagnostic revision for background probes. A nil LastTestedAt
// with MatchLastTestedAt set matches an untested server, not any diagnostic.
type ServerDiagnosticsRevision struct {
	ConfigurationUpdatedAt time.Time
	LastTestedAt           *time.Time
	MatchLastTestedAt      bool
}

func (p *Pool) CreateServer(ctx context.Context, server ServerRecord) (ServerRecord, error) {
	if server.ID == uuid.Nil || server.EnvironmentID == uuid.Nil || server.ProviderID == "" || server.TargetKey == "" {
		return ServerRecord{}, ErrServerNotFound
	}
	settings, encrypted, err := encodeServerStorage(server)
	if err != nil {
		return ServerRecord{}, err
	}
	created, err := p.queries(ctx).CreateServer(ctx, sqlc.CreateServerParams{
		ID: uuidParam(server.ID), EnvironmentID: uuidParam(server.EnvironmentID), Name: server.Name,
		ProviderID: server.ProviderID, TargetKey: server.TargetKey, Settings: settings, EncryptedSecrets: encrypted,
		DiscoveredDaemonType: nullableText(server.DiscoveredDaemonType),
		DiscoveredVersion:    nullableText(server.DiscoveredVersion), LastTestStatus: nullableText(server.LastTestStatus),
		LastTestCode: nullableText(server.LastTestCode),
		LastTestedAt: nullableTimestamptz(server.LastTestedAt), CreatedAt: timestamptz(server.CreatedAt), UpdatedAt: timestamptz(server.UpdatedAt), ConfigurationUpdatedAt: timestamptz(server.ConfigurationUpdatedAt),
	})
	if err != nil {
		kind := ErrQuery
		if isUniqueViolation(err) {
			kind = ErrServerConflict
		}
		return ServerRecord{}, &Error{Operation: "create DNS connection", Kind: kind, cause: err}
	}
	return serverRecord(created)
}

func (p *Pool) ServerByID(ctx context.Context, id uuid.UUID) (ServerRecord, error) {
	if id == uuid.Nil {
		return ServerRecord{}, ErrServerNotFound
	}
	server, err := p.queries(ctx).GetServerByID(ctx, uuidParam(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ServerRecord{}, ErrServerNotFound
	}
	if err != nil {
		return ServerRecord{}, &Error{Operation: "load DNS connection", Kind: ErrQuery, cause: err}
	}
	return serverRecord(server)
}

func (p *Pool) ServerEnvironment(ctx context.Context, id uuid.UUID) (uuid.UUID, error) {
	environmentID, err := p.queries(ctx).GetServerEnvironment(ctx, uuidParam(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrServerNotFound
	}
	if err != nil {
		return uuid.Nil, &Error{Operation: "load DNS connection environment", Kind: ErrQuery, cause: err}
	}
	return uuidFromParam(environmentID), nil
}

func (p *Pool) ServerRegistrations(ctx context.Context, environmentID, id uuid.UUID) ([]ServerRegistration, error) {
	rows, err := p.queries(ctx).ListServerRegistrations(ctx, sqlc.ListServerRegistrationsParams{
		EnvironmentID: uuidParam(environmentID), ServerID: uuidParam(id),
	})
	if err != nil {
		return nil, &Error{Operation: "list DNS connection registrations", Kind: ErrQuery, cause: err}
	}
	result := make([]ServerRegistration, 0, len(rows))
	for _, row := range rows {
		result = append(result, ServerRegistration{
			ID: uuidFromParam(row.ID), EnvironmentID: uuidFromParam(row.EnvironmentID),
		})
	}
	return result, nil
}

func (p *Pool) ListServersByEnvironment(ctx context.Context, environmentID uuid.UUID, allowedIDs []uuid.UUID, limit, offset int) ([]ServerRecord, int64, error) {
	if environmentID == uuid.Nil {
		return nil, 0, ErrServerNotFound
	}
	var serverIDs []pgtype.UUID
	if allowedIDs != nil {
		serverIDs = make([]pgtype.UUID, len(allowedIDs))
		for i, id := range allowedIDs {
			serverIDs[i] = uuidParam(id)
		}
	}
	queries := p.queries(ctx)
	environment := uuidParam(environmentID)
	rows, err := queries.ListServersByEnvironment(ctx, sqlc.ListServersByEnvironmentParams{
		EnvironmentID: environment, Limit: int32(limit), Offset: int32(offset), ServerIds: serverIDs, //nolint:gosec // service layer bounds pagination
	})
	if err != nil {
		return nil, 0, &Error{Operation: "list DNS connections", Kind: ErrQuery, cause: err}
	}
	total, err := queries.CountServersByEnvironment(ctx, sqlc.CountServersByEnvironmentParams{
		EnvironmentID: environment, ServerIds: serverIDs,
	})
	if err != nil {
		return nil, 0, &Error{Operation: "count DNS connections", Kind: ErrQuery, cause: err}
	}
	result := make([]ServerRecord, 0, len(rows))
	for _, row := range rows {
		record, err := serverRecord(row)
		if err != nil {
			return nil, 0, err
		}
		result = append(result, record)
	}
	return result, total, nil
}

// ListServerHealthBatch bounds encrypted configuration reads for internal
// diagnostics. The primary-key cursor is exclusive and independent of names.
func (p *Pool) ListServerHealthBatch(ctx context.Context, after uuid.UUID, limit int) ([]ServerRecord, error) {
	if limit <= 0 || limit > 128 {
		return nil, ErrInvalidServer
	}
	rows, err := p.queries(ctx).ListServerHealthBatch(ctx, sqlc.ListServerHealthBatchParams{ID: uuidParam(after), Limit: int32(limit)})
	if err != nil {
		return nil, &Error{Operation: "list DNS connections for health checks", Kind: ErrQuery, cause: err}
	}
	result := make([]ServerRecord, 0, len(rows))
	for _, row := range rows {
		record, err := serverRecord(row)
		if err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	return result, nil
}

func (p *Pool) DeleteServer(ctx context.Context, environmentID, id uuid.UUID) error {
	if environmentID == uuid.Nil || id == uuid.Nil {
		return ErrServerNotFound
	}
	deleted, err := p.queries(ctx).DeleteServer(ctx, sqlc.DeleteServerParams{ID: uuidParam(id), EnvironmentID: uuidParam(environmentID)})
	if err != nil {
		return &Error{Operation: "delete DNS connection", Kind: ErrQuery, cause: err}
	}
	if deleted == 0 {
		return ErrServerNotFound
	}
	return nil
}

func (p *Pool) UpdateServer(ctx context.Context, server ServerRecord, expectedUpdatedAt, expectedConfigurationUpdatedAt time.Time, nameSet bool) (ServerRecord, error) {
	if server.EnvironmentID == uuid.Nil || server.ID == uuid.Nil || server.ProviderID == "" || server.TargetKey == "" || expectedUpdatedAt.IsZero() || expectedConfigurationUpdatedAt.IsZero() {
		return ServerRecord{}, ErrServerNotFound
	}
	settings, encrypted, err := encodeServerStorage(server)
	if err != nil {
		return ServerRecord{}, err
	}
	updated, err := p.queries(ctx).UpdateServer(ctx, sqlc.UpdateServerParams{
		NameSet: nameSet,
		ID:      uuidParam(server.ID), EnvironmentID: uuidParam(server.EnvironmentID), Name: server.Name,
		Settings: settings, EncryptedSecrets: encrypted, UpdatedAt: timestamptz(server.UpdatedAt), ConfigurationUpdatedAt: timestamptz(server.ConfigurationUpdatedAt), ConfigurationUpdatedAt_2: timestamptz(expectedConfigurationUpdatedAt), UpdatedAt_2: timestamptz(expectedUpdatedAt),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ServerRecord{}, p.classifyServerUpdate(ctx, server)
	}
	if err != nil {
		kind := ErrQuery
		if isUniqueViolation(err) {
			kind = ErrServerConflict
		}
		return ServerRecord{}, &Error{Operation: "update DNS connection", Kind: kind, cause: err}
	}
	return serverRecord(updated)
}

func (p *Pool) UpdateServerName(ctx context.Context, server ServerRecord) (ServerRecord, error) {
	if server.EnvironmentID == uuid.Nil || server.ID == uuid.Nil {
		return ServerRecord{}, ErrServerNotFound
	}
	updated, err := p.queries(ctx).UpdateServerName(ctx, sqlc.UpdateServerNameParams{
		ID: uuidParam(server.ID), EnvironmentID: uuidParam(server.EnvironmentID), Name: server.Name,
		UpdatedAt: timestamptz(server.UpdatedAt),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ServerRecord{}, ErrServerNotFound
	}
	if err != nil {
		kind := ErrQuery
		if isUniqueViolation(err) {
			kind = ErrServerConflict
		}
		return ServerRecord{}, NewError("update DNS connection name", kind, err)
	}
	return serverRecord(updated)
}

func (p *Pool) classifyServerUpdate(ctx context.Context, server ServerRecord) error {
	current, err := p.ServerByID(ctx, server.ID)
	if errors.Is(err, ErrServerNotFound) || (err == nil && current.EnvironmentID != server.EnvironmentID) {
		return ErrServerNotFound
	}
	if err != nil {
		return err
	}
	return ErrServerChanged
}

func (p *Pool) UpdateServerDiagnostics(ctx context.Context, server ServerRecord, expected ServerDiagnosticsRevision) (ServerRecord, error) {
	if server.EnvironmentID == uuid.Nil || server.ID == uuid.Nil {
		return ServerRecord{}, ErrServerNotFound
	}
	updated, err := p.queries(ctx).UpdateServerDiagnostics(ctx, sqlc.UpdateServerDiagnosticsParams{
		ID: uuidParam(server.ID), EnvironmentID: uuidParam(server.EnvironmentID),
		DiscoveredDaemonType: nullableText(server.DiscoveredDaemonType), DiscoveredVersion: nullableText(server.DiscoveredVersion),
		LastTestStatus: nullableText(server.LastTestStatus), LastTestCode: nullableText(server.LastTestCode),
		LastTestedAt: nullableTimestamptz(server.LastTestedAt),
		UpdatedAt:    timestamptz(server.UpdatedAt), ConfigurationUpdatedAt: timestamptz(expected.ConfigurationUpdatedAt),
		MatchLastTestedAt: expected.MatchLastTestedAt, ExpectedLastTestedAt: nullableTimestamptz(expected.LastTestedAt),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ServerRecord{}, ErrServerChanged
	}
	if err != nil {
		return ServerRecord{}, &Error{Operation: "update DNS connection diagnostics", Kind: ErrQuery, cause: err}
	}
	return serverRecord(updated)
}

func encodeServerStorage(server ServerRecord) ([]byte, []byte, error) {
	if server.Settings == nil {
		server.Settings = map[string]string{}
	}
	if server.EncryptedSecrets == nil {
		server.EncryptedSecrets = map[string]ServerSecret{}
	}
	settings, err := json.Marshal(server.Settings)
	if err != nil {
		return nil, nil, NewError("encode DNS connection settings", ErrInvalidServer, err)
	}
	encrypted, err := json.Marshal(server.EncryptedSecrets)
	if err != nil {
		return nil, nil, NewError("encode DNS connection secrets", ErrInvalidServer, err)
	}
	return settings, encrypted, nil
}

func serverRecord(value sqlc.IzenaServer) (ServerRecord, error) {
	record := ServerRecord{
		ID: uuidFromParam(value.ID), EnvironmentID: uuidFromParam(value.EnvironmentID), Name: value.Name,
		ProviderID: value.ProviderID, TargetKey: value.TargetKey,
		DiscoveredDaemonType: nullableString(value.DiscoveredDaemonType),
		DiscoveredVersion:    nullableString(value.DiscoveredVersion), LastTestStatus: nullableString(value.LastTestStatus),
		LastTestCode: nullableString(value.LastTestCode),
		LastTestedAt: nullableTime(value.LastTestedAt), CreatedAt: value.CreatedAt.Time, UpdatedAt: value.UpdatedAt.Time, ConfigurationUpdatedAt: value.ConfigurationUpdatedAt.Time,
	}
	if err := json.Unmarshal(value.Settings, &record.Settings); err != nil {
		return ServerRecord{}, NewError("decode DNS connection settings", ErrQuery, err)
	}
	if err := json.Unmarshal(value.EncryptedSecrets, &record.EncryptedSecrets); err != nil {
		return ServerRecord{}, NewError("decode DNS connection secrets", ErrQuery, err)
	}
	return record, nil
}
