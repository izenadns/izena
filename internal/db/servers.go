package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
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
	bun.BaseModel `bun:"table:servers"`

	ID                     uuid.UUID
	EnvironmentID          uuid.UUID
	Name                   string
	ProviderID             string
	TargetKey              string
	Settings               map[string]string       `bun:"type:json"`
	EncryptedSecrets       map[string]ServerSecret `bun:"type:json"`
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

// ServerBinding holds the saved settings and identity used for a connection.
// An empty target key marks settings the connector rejected.
type ServerBinding struct {
	TargetKey string
	Settings  map[string]string
}

// ServerDiagnosticsRevision guards connection configuration, and optionally
// the observed diagnostic revision for background probes. A nil LastTestedAt
// with MatchLastTestedAt set matches an untested server, not any diagnostic.
type ServerDiagnosticsRevision struct {
	ConfigurationUpdatedAt time.Time
	LastTestedAt           *time.Time
	MatchLastTestedAt      bool
	UnchangedHealth        bool
}

func (p *Pool) CreateServer(ctx context.Context, record ServerRecord) (ServerRecord, error) {
	if record.ID == uuid.Nil || record.EnvironmentID == uuid.Nil || record.ProviderID == "" || record.TargetKey == "" {
		return ServerRecord{}, ErrServerNotFound
	}
	normalizeServerStorage(&record)
	var created ServerRecord
	err := p.InTransaction(ctx, func(ctx context.Context) error {
		var err error
		created, err = p.insertServer(ctx, record)
		if err != nil {
			return err
		}
		return p.createServerWork(ctx, created.ID)
	})
	if err != nil {
		return ServerRecord{}, err
	}
	return created, nil
}

func (p *Pool) insertServer(ctx context.Context, record ServerRecord) (ServerRecord, error) {
	var created ServerRecord
	dbConn, err := p.queries(ctx)
	if err != nil {
		return ServerRecord{}, err
	}
	err = dbConn.NewInsert().Model(&record).
		Value("last_tested_at", "?", p.nullableDBTime(record.LastTestedAt)).
		Value("created_at", "?", p.dbTime(record.CreatedAt)).
		Value("updated_at", "?", p.dbTime(record.UpdatedAt)).
		Value("configuration_updated_at", "?", p.dbTime(record.ConfigurationUpdatedAt)).
		Returning("?Columns").Scan(ctx, &created)
	return recordResult("create DNS connection", created, err, ErrServerNotFound, ErrServerConflict)
}

func (p *Pool) ServerByID(ctx context.Context, id uuid.UUID) (ServerRecord, error) {
	if id == uuid.Nil {
		return ServerRecord{}, ErrServerNotFound
	}
	var row ServerRecord
	dbConn, err := p.queries(ctx)
	if err != nil {
		return ServerRecord{}, err
	}
	err = dbConn.NewSelect().Model(&row).Where("id = ?", id).Scan(ctx)
	return recordResult("load DNS connection", row, err, ErrServerNotFound, ErrServerConflict)
}

// ServerParents returns the parents of only the requested live registrations.
func (p *Pool) ServerParents(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]uuid.UUID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var registrations []ServerRegistration
	err = dbConn.NewSelect().Model((*ServerRecord)(nil)).
		Column("id", "environment_id").Where("id IN (?)", bun.List(ids)).Scan(ctx, &registrations)
	if err != nil {
		return nil, queryError("load DNS connection registrations", err)
	}
	parents := make(map[uuid.UUID]uuid.UUID, len(registrations))
	for _, registration := range registrations {
		parents[registration.ID] = registration.EnvironmentID
	}
	return parents, nil
}

func (p *Pool) ServerRegistrationsByTarget(ctx context.Context, providerID, targetKey string) ([]ServerRegistration, error) {
	result := make([]ServerRegistration, 0)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	err = dbConn.NewSelect().Model((*ServerRecord)(nil)).Column("id", "environment_id").
		Where("provider_id = ? AND target_key = ?", providerID, targetKey).Order("id").Scan(ctx, &result)
	if err != nil {
		return nil, queryError("list DNS connection registrations", err)
	}
	return result, nil
}

func (p *Pool) ListServersByEnvironment(ctx context.Context, environmentID uuid.UUID, allowedIDs []uuid.UUID, limit, offset int) ([]ServerRecord, int64, error) {
	if environmentID == uuid.Nil {
		return nil, 0, ErrServerNotFound
	}
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, 0, err
	}
	visible := dbConn.NewSelect().Model((*ServerRecord)(nil)).Where("environment_id = ?", environmentID)
	if allowedIDs != nil {
		visible.Where("id IN (?)", bun.List(allowedIDs))
	}
	records := make([]ServerRecord, 0)
	total, err := visible.OrderExpr("name COLLATE ?, id", p.binaryCollation()).
		Limit(int64(limit)).Offset(int64(offset)).ScanAndCount(ctx, &records)
	if err != nil {
		return nil, 0, queryError("list DNS connections", err)
	}
	return records, total, nil
}

// ListServerBatch uses an exclusive primary-key cursor independent of names.
func (p *Pool) ListServerBatch(ctx context.Context, after uuid.UUID, limit int) ([]ServerRecord, error) {
	if limit <= 0 || limit > 128 {
		return nil, ErrInvalidServer
	}
	records := make([]ServerRecord, 0)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	err = dbConn.NewSelect().Model((*ServerRecord)(nil)).Where("id > ?", after).Order("id").Limit(int64(limit)).Scan(ctx, &records)
	if err != nil {
		return nil, queryError("list DNS connection batch", err)
	}
	return records, nil
}

func (p *Pool) UpdateServerBindings(ctx context.Context, bindings map[uuid.UUID]ServerBinding) error {
	configuredAt := time.Now().UTC()
	return p.InTransaction(ctx, func(ctx context.Context) error {
		dbConn, err := p.queries(ctx)
		if err != nil {
			return err
		}
		for id, binding := range bindings {
			update := dbConn.NewUpdate().Model((*ServerRecord)(nil)).Where("id = ?", id).
				Set("target_key = ?", binding.TargetKey).
				Set("settings = ?", binding.Settings).
				Set("configuration_updated_at = ?", p.dbTime(configuredAt)).
				Set("discovered_daemon_type = NULL").
				Set("discovered_version = NULL")
			if binding.TargetKey == "" {
				update.Set("last_test_status = ?", "failed").
					Set("last_test_code = ?", "invalid_server").
					Set("last_tested_at = ?", p.dbTime(configuredAt))
			} else {
				update.Set("last_test_status = NULL").
					Set("last_test_code = NULL").
					Set("last_tested_at = NULL")
			}
			if _, err := update.Exec(ctx); err != nil {
				return queryError("update DNS connection binding", err)
			}
			if err := resetServerWork(ctx, dbConn, id, false); err != nil {
				return err
			}
		}
		return nil
	})
}

func (p *Pool) DeleteServer(ctx context.Context, environmentID, id uuid.UUID) error {
	if environmentID == uuid.Nil || id == uuid.Nil {
		return ErrServerNotFound
	}
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	result, err := dbConn.NewDelete().Model((*ServerRecord)(nil)).
		Where("id = ? AND environment_id = ?", id, environmentID).Exec(ctx)
	if err != nil {
		return queryError("delete DNS connection", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return queryError("delete DNS connection", err)
	}
	if count == 0 {
		return ErrServerNotFound
	}
	return nil
}

func (p *Pool) UpdateServer(ctx context.Context, record ServerRecord, expectedUpdatedAt, expectedConfigurationUpdatedAt time.Time, nameSet bool) (ServerRecord, error) {
	if record.EnvironmentID == uuid.Nil || record.ID == uuid.Nil || record.ProviderID == "" || record.TargetKey == "" || expectedUpdatedAt.IsZero() || expectedConfigurationUpdatedAt.IsZero() {
		return ServerRecord{}, ErrServerNotFound
	}
	var row ServerRecord
	err := p.InTransaction(ctx, func(ctx context.Context) error {
		var err error
		row, err = p.updateServer(ctx, record, expectedUpdatedAt, expectedConfigurationUpdatedAt, nameSet)
		if err != nil {
			return err
		}
		return resetServerWork(ctx, p.transaction(ctx).sql, record.ID, false)
	})
	if err != nil {
		return ServerRecord{}, err
	}
	return row, nil
}

func (p *Pool) updateServer(ctx context.Context, record ServerRecord, expectedUpdatedAt, expectedConfigurationUpdatedAt time.Time, nameSet bool) (ServerRecord, error) {
	normalizeServerStorage(&record)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return ServerRecord{}, err
	}
	update := p.serverUpdate(dbConn, record).
		Where("configuration_updated_at = ?", p.dbTime(expectedConfigurationUpdatedAt)).
		Set("settings = ?", record.Settings).
		Set("encrypted_secrets = ?", record.EncryptedSecrets).
		Set("discovered_daemon_type = NULL").
		Set("discovered_version = NULL").
		Set("last_test_status = NULL").
		Set("last_test_code = NULL").
		Set("last_tested_at = NULL").
		Set("configuration_updated_at = ?", p.dbTime(record.ConfigurationUpdatedAt))
	if nameSet {
		update.Where("updated_at = ?", p.dbTime(expectedUpdatedAt)).Set("name = ?", record.Name)
	}
	var row ServerRecord
	err = update.Scan(ctx, &row)
	if errors.Is(err, sql.ErrNoRows) {
		return ServerRecord{}, p.classifyServerUpdate(ctx, record)
	}
	return recordResult("update DNS connection", row, err, ErrServerNotFound, ErrServerConflict)
}

func (p *Pool) UpdateServerName(ctx context.Context, record ServerRecord) (ServerRecord, error) {
	if record.EnvironmentID == uuid.Nil || record.ID == uuid.Nil {
		return ServerRecord{}, ErrServerNotFound
	}
	var row ServerRecord
	dbConn, err := p.queries(ctx)
	if err != nil {
		return ServerRecord{}, err
	}
	err = p.serverUpdate(dbConn, record).Set("name = ?", record.Name).Scan(ctx, &row)
	return recordResult("update DNS connection name", row, err, ErrServerNotFound, ErrServerConflict)
}

func (p *Pool) classifyServerUpdate(ctx context.Context, server ServerRecord) error {
	current, err := p.ServerByID(ctx, server.ID)
	if err != nil {
		return err
	}
	if current.EnvironmentID != server.EnvironmentID {
		return ErrServerNotFound
	}
	return ErrServerChanged
}

func (p *Pool) UpdateServerDiagnostics(ctx context.Context, record ServerRecord, expected ServerDiagnosticsRevision) (ServerRecord, error) {
	var row ServerRecord
	err := p.InTransaction(ctx, func(ctx context.Context) error {
		var err error
		row, err = p.updateServerDiagnostics(ctx, record, expected)
		if err != nil || (expected.MatchLastTestedAt && expected.UnchangedHealth) {
			return err
		}
		return resetServerWork(ctx, p.transaction(ctx).sql, record.ID, true)
	})
	if err != nil {
		return ServerRecord{}, err
	}
	return row, nil
}

func (p *Pool) updateServerDiagnostics(ctx context.Context, record ServerRecord, expected ServerDiagnosticsRevision) (ServerRecord, error) {
	if record.EnvironmentID == uuid.Nil || record.ID == uuid.Nil {
		return ServerRecord{}, ErrServerNotFound
	}
	dbConn, err := p.queries(ctx)
	if err != nil {
		return ServerRecord{}, err
	}
	update := p.serverUpdate(dbConn, record).
		Where("configuration_updated_at = ?", p.dbTime(expected.ConfigurationUpdatedAt)).
		Set("discovered_daemon_type = ?", record.DiscoveredDaemonType).
		Set("discovered_version = ?", record.DiscoveredVersion).
		Set("last_test_status = ?", record.LastTestStatus).
		Set("last_test_code = ?", record.LastTestCode).
		Set("last_tested_at = ?", p.nullableDBTime(record.LastTestedAt))
	if expected.MatchLastTestedAt {
		if expected.LastTestedAt == nil {
			update.Where("last_tested_at IS NULL")
		} else {
			update.Where("last_tested_at = ?", p.dbTime(*expected.LastTestedAt))
		}
	}
	var row ServerRecord
	if err := update.Scan(ctx, &row); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ServerRecord{}, ErrServerChanged
		}
		return ServerRecord{}, queryError("update DNS connection diagnostics", err)
	}
	return row, nil
}

func (p *Pool) serverUpdate(queries bun.IDB, record ServerRecord) *bun.UpdateQuery {
	biggest := "greatest"
	if p.engine == engineSQLite {
		biggest = "max"
	}
	return queries.NewUpdate().Model((*ServerRecord)(nil)).
		Where("id = ? AND environment_id = ?", record.ID, record.EnvironmentID).
		Set("updated_at = "+biggest+"(updated_at, ?)", p.dbTime(record.UpdatedAt)).
		Returning("?Columns")
}

func normalizeServerStorage(record *ServerRecord) {
	if record.Settings == nil {
		record.Settings = map[string]string{}
	}
	if record.EncryptedSecrets == nil {
		record.EncryptedSecrets = map[string]ServerSecret{}
	}
}
