package db

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var (
	ErrInvalidPDNSServer  = errors.New("invalid PowerDNS server persistence input")
	ErrPDNSServerNotFound = errors.New("PowerDNS server not found")
	ErrPDNSServerConflict = errors.New("PowerDNS server conflicts with existing state")
	ErrPDNSServerChanged  = errors.New("PowerDNS server changed while update was running")
)

// PDNSServerRecord is the application-owned persistence representation. The
// API key is retained only as encrypted envelope columns and is never exposed
// as plaintext by this package.
type PDNSServerRecord struct {
	ID                     uuid.UUID
	EnvironmentID          uuid.UUID
	Name                   string
	BaseURL                string
	ServerID               string
	APIKeyVersion          int16
	APIKeyNonce            []byte
	APIKeyCiphertext       []byte
	CABundlePEM            *string
	DiscoveredDaemonType   *string
	DiscoveredVersion      *string
	LastTestStatus         *string
	LastTestCode           *string
	LastTestedAt           *time.Time
	CreatedAt              time.Time
	UpdatedAt              time.Time
	ConfigurationUpdatedAt time.Time
}

type PDNSServerMetadataChanges struct {
	NameSet     bool
	CABundleSet bool
}

type PDNSServerRegistration struct {
	ID            uuid.UUID
	EnvironmentID uuid.UUID
}

// PDNSServerDiagnosticsRevision guards connection configuration, and optionally
// the observed diagnostic revision for background probes. A nil LastTestedAt
// with MatchLastTestedAt set matches an untested server, not any diagnostic.
type PDNSServerDiagnosticsRevision struct {
	ConfigurationUpdatedAt time.Time
	LastTestedAt           *time.Time
	MatchLastTestedAt      bool
}

func (p *Pool) CreatePDNSServer(ctx context.Context, server PDNSServerRecord) (PDNSServerRecord, error) {
	if server.ID == uuid.Nil || server.EnvironmentID == uuid.Nil || len(server.APIKeyNonce) == 0 || len(server.APIKeyCiphertext) == 0 {
		return PDNSServerRecord{}, ErrPDNSServerNotFound
	}
	created, err := p.queries(ctx).CreatePDNSServer(ctx, sqlc.CreatePDNSServerParams{
		ID: uuidParam(server.ID), EnvironmentID: uuidParam(server.EnvironmentID), Name: server.Name,
		BaseUrl: server.BaseURL, ServerID: server.ServerID, ApiKeyVersion: server.APIKeyVersion,
		ApiKeyNonce: append([]byte(nil), server.APIKeyNonce...), ApiKeyCiphertext: append([]byte(nil), server.APIKeyCiphertext...),
		CaBundlePem: nullableText(server.CABundlePEM), DiscoveredDaemonType: nullableText(server.DiscoveredDaemonType),
		DiscoveredVersion: nullableText(server.DiscoveredVersion), LastTestStatus: nullableText(server.LastTestStatus),
		LastTestCode: nullableText(server.LastTestCode),
		LastTestedAt: nullableTimestamptz(server.LastTestedAt), CreatedAt: timestamptz(server.CreatedAt), UpdatedAt: timestamptz(server.UpdatedAt), ConfigurationUpdatedAt: timestamptz(server.ConfigurationUpdatedAt),
	})
	if err != nil {
		kind := ErrQuery
		if isUniqueViolation(err) {
			kind = ErrPDNSServerConflict
		}
		return PDNSServerRecord{}, &Error{Operation: "create PowerDNS server", Kind: kind, cause: err}
	}
	return pdnsServerRecord(created), nil
}

func (p *Pool) PDNSServerByID(ctx context.Context, id uuid.UUID) (PDNSServerRecord, error) {
	if id == uuid.Nil {
		return PDNSServerRecord{}, ErrPDNSServerNotFound
	}
	server, err := p.queries(ctx).GetPDNSServerByID(ctx, uuidParam(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return PDNSServerRecord{}, ErrPDNSServerNotFound
	}
	if err != nil {
		return PDNSServerRecord{}, &Error{Operation: "load PowerDNS server", Kind: ErrQuery, cause: err}
	}
	return pdnsServerRecord(server), nil
}

func (p *Pool) PDNSServerEnvironment(ctx context.Context, id uuid.UUID) (uuid.UUID, error) {
	environmentID, err := p.queries(ctx).GetPDNSServerEnvironment(ctx, uuidParam(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrPDNSServerNotFound
	}
	if err != nil {
		return uuid.Nil, &Error{Operation: "load PowerDNS server environment", Kind: ErrQuery, cause: err}
	}
	return uuidFromParam(environmentID), nil
}

func (p *Pool) PDNSServerRegistrations(ctx context.Context, environmentID, id uuid.UUID) ([]PDNSServerRegistration, error) {
	rows, err := p.queries(ctx).ListPDNSServerRegistrations(ctx, sqlc.ListPDNSServerRegistrationsParams{
		EnvironmentID: uuidParam(environmentID), ServerID: uuidParam(id),
	})
	if err != nil {
		return nil, &Error{Operation: "list PowerDNS server registrations", Kind: ErrQuery, cause: err}
	}
	result := make([]PDNSServerRegistration, 0, len(rows))
	for _, row := range rows {
		result = append(result, PDNSServerRegistration{
			ID: uuidFromParam(row.ID), EnvironmentID: uuidFromParam(row.EnvironmentID),
		})
	}
	return result, nil
}

func (p *Pool) ListPDNSServersByEnvironment(ctx context.Context, environmentID uuid.UUID, allowedIDs []uuid.UUID, limit, offset int) ([]PDNSServerRecord, int64, error) {
	if environmentID == uuid.Nil {
		return nil, 0, ErrPDNSServerNotFound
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
	rows, err := queries.ListPDNSServersByEnvironment(ctx, sqlc.ListPDNSServersByEnvironmentParams{
		EnvironmentID: environment, Limit: int32(limit), Offset: int32(offset), ServerIds: serverIDs, //nolint:gosec // service layer bounds pagination
	})
	if err != nil {
		return nil, 0, &Error{Operation: "list PowerDNS servers", Kind: ErrQuery, cause: err}
	}
	total, err := queries.CountPDNSServersByEnvironment(ctx, sqlc.CountPDNSServersByEnvironmentParams{
		EnvironmentID: environment, ServerIds: serverIDs,
	})
	if err != nil {
		return nil, 0, &Error{Operation: "count PowerDNS servers", Kind: ErrQuery, cause: err}
	}
	result := make([]PDNSServerRecord, 0, len(rows))
	for _, row := range rows {
		result = append(result, pdnsServerRecord(row))
	}
	return result, total, nil
}

// ListPDNSServerHealthBatch bounds encrypted configuration reads for internal
// diagnostics. The primary-key cursor is exclusive and independent of names.
func (p *Pool) ListPDNSServerHealthBatch(ctx context.Context, after uuid.UUID, limit int) ([]PDNSServerRecord, error) {
	if limit <= 0 || limit > 128 {
		return nil, ErrInvalidPDNSServer
	}
	rows, err := p.queries(ctx).ListPDNSServerHealthBatch(ctx, sqlc.ListPDNSServerHealthBatchParams{ID: uuidParam(after), Limit: int32(limit)})
	if err != nil {
		return nil, &Error{Operation: "list PowerDNS servers for health checks", Kind: ErrQuery, cause: err}
	}
	result := make([]PDNSServerRecord, 0, len(rows))
	for _, row := range rows {
		result = append(result, pdnsServerRecord(row))
	}
	return result, nil
}

func (p *Pool) DeletePDNSServer(ctx context.Context, environmentID, id uuid.UUID) error {
	if environmentID == uuid.Nil || id == uuid.Nil {
		return ErrPDNSServerNotFound
	}
	deleted, err := p.queries(ctx).DeletePDNSServer(ctx, sqlc.DeletePDNSServerParams{ID: uuidParam(id), EnvironmentID: uuidParam(environmentID)})
	if err != nil {
		return &Error{Operation: "delete PowerDNS server", Kind: ErrQuery, cause: err}
	}
	if deleted == 0 {
		return ErrPDNSServerNotFound
	}
	return nil
}

func (p *Pool) UpdatePDNSServer(ctx context.Context, server PDNSServerRecord, expectedUpdatedAt, expectedConfigurationUpdatedAt time.Time) (PDNSServerRecord, error) {
	if server.EnvironmentID == uuid.Nil || server.ID == uuid.Nil || len(server.APIKeyNonce) == 0 || len(server.APIKeyCiphertext) == 0 || expectedUpdatedAt.IsZero() || expectedConfigurationUpdatedAt.IsZero() {
		return PDNSServerRecord{}, ErrPDNSServerNotFound
	}
	updated, err := p.queries(ctx).UpdatePDNSServer(ctx, sqlc.UpdatePDNSServerParams{
		ID: uuidParam(server.ID), EnvironmentID: uuidParam(server.EnvironmentID), Name: server.Name,
		ApiKeyVersion: server.APIKeyVersion,
		ApiKeyNonce:   append([]byte(nil), server.APIKeyNonce...), ApiKeyCiphertext: append([]byte(nil), server.APIKeyCiphertext...),
		CaBundlePem: nullableText(server.CABundlePEM), UpdatedAt: timestamptz(server.UpdatedAt), ConfigurationUpdatedAt: timestamptz(server.ConfigurationUpdatedAt), ConfigurationUpdatedAt_2: timestamptz(expectedConfigurationUpdatedAt), UpdatedAt_2: timestamptz(expectedUpdatedAt),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return PDNSServerRecord{}, p.classifyPDNSServerUpdate(ctx, server)
	}
	if err != nil {
		kind := ErrQuery
		if isUniqueViolation(err) {
			kind = ErrPDNSServerConflict
		}
		return PDNSServerRecord{}, &Error{Operation: "update PowerDNS server", Kind: kind, cause: err}
	}
	return pdnsServerRecord(updated), nil
}

func (p *Pool) UpdatePDNSServerMetadata(ctx context.Context, server PDNSServerRecord, changes PDNSServerMetadataChanges) (PDNSServerRecord, error) {
	if server.EnvironmentID == uuid.Nil || server.ID == uuid.Nil {
		return PDNSServerRecord{}, ErrPDNSServerNotFound
	}
	updated, err := p.queries(ctx).UpdatePDNSServerMetadata(ctx, sqlc.UpdatePDNSServerMetadataParams{
		ID: uuidParam(server.ID), EnvironmentID: uuidParam(server.EnvironmentID), NameSet: changes.NameSet, Name: server.Name,
		CaBundleSet: changes.CABundleSet, CaBundlePem: nullableText(server.CABundlePEM),
		UpdatedAt: timestamptz(server.UpdatedAt),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return PDNSServerRecord{}, ErrPDNSServerNotFound
	}
	if err != nil {
		kind := ErrQuery
		if isUniqueViolation(err) {
			kind = ErrPDNSServerConflict
		}
		return PDNSServerRecord{}, &Error{Operation: "update PowerDNS server metadata", Kind: kind, cause: err}
	}
	return pdnsServerRecord(updated), nil
}

func (p *Pool) classifyPDNSServerUpdate(ctx context.Context, server PDNSServerRecord) error {
	current, err := p.PDNSServerByID(ctx, server.ID)
	if errors.Is(err, ErrPDNSServerNotFound) || (err == nil && current.EnvironmentID != server.EnvironmentID) {
		return ErrPDNSServerNotFound
	}
	if err != nil {
		return err
	}
	return ErrPDNSServerChanged
}

func (p *Pool) UpdatePDNSServerDiagnostics(ctx context.Context, server PDNSServerRecord, expected PDNSServerDiagnosticsRevision) (PDNSServerRecord, error) {
	if server.EnvironmentID == uuid.Nil || server.ID == uuid.Nil {
		return PDNSServerRecord{}, ErrPDNSServerNotFound
	}
	updated, err := p.queries(ctx).UpdatePDNSServerDiagnostics(ctx, sqlc.UpdatePDNSServerDiagnosticsParams{
		ID: uuidParam(server.ID), EnvironmentID: uuidParam(server.EnvironmentID),
		DiscoveredDaemonType: nullableText(server.DiscoveredDaemonType), DiscoveredVersion: nullableText(server.DiscoveredVersion),
		LastTestStatus: nullableText(server.LastTestStatus), LastTestCode: nullableText(server.LastTestCode),
		LastTestedAt: nullableTimestamptz(server.LastTestedAt),
		UpdatedAt:    timestamptz(server.UpdatedAt), ConfigurationUpdatedAt: timestamptz(expected.ConfigurationUpdatedAt),
		MatchLastTestedAt: expected.MatchLastTestedAt, ExpectedLastTestedAt: nullableTimestamptz(expected.LastTestedAt),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return PDNSServerRecord{}, ErrPDNSServerChanged
	}
	if err != nil {
		return PDNSServerRecord{}, &Error{Operation: "update PowerDNS server diagnostics", Kind: ErrQuery, cause: err}
	}
	return pdnsServerRecord(updated), nil
}

func pdnsServerRecord(value sqlc.IzenaPdnsServer) PDNSServerRecord {
	return PDNSServerRecord{
		ID: uuidFromParam(value.ID), EnvironmentID: uuidFromParam(value.EnvironmentID), Name: value.Name,
		BaseURL: value.BaseUrl, ServerID: value.ServerID, APIKeyVersion: value.ApiKeyVersion,
		APIKeyNonce: append([]byte(nil), value.ApiKeyNonce...), APIKeyCiphertext: append([]byte(nil), value.ApiKeyCiphertext...),
		CABundlePEM: nullableString(value.CaBundlePem), DiscoveredDaemonType: nullableString(value.DiscoveredDaemonType),
		DiscoveredVersion: nullableString(value.DiscoveredVersion), LastTestStatus: nullableString(value.LastTestStatus),
		LastTestCode: nullableString(value.LastTestCode),
		LastTestedAt: nullableTime(value.LastTestedAt), CreatedAt: value.CreatedAt.Time, UpdatedAt: value.UpdatedAt.Time, ConfigurationUpdatedAt: value.ConfigurationUpdatedAt.Time,
	}
}
