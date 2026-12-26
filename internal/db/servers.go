package db

import (
	"context"
	"database/sql"
	"errors"
	"slices"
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
	InvalidBinding         bool
	StorageConfirmed       bool
	Members                []ServerEndpoint        `bun:"type:json"`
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

// ServerBinding applies connector validation to an existing storage identity.
type ServerBinding struct {
	ExpectedTargetKey string
	Members           []ServerEndpoint
	Settings          map[string]string
	Invalid           bool
}

// ServerDiagnosticsRevision guards connection configuration, and optionally
// the observed diagnostic revision for background probes. A nil LastTestedAt
// with MatchLastTestedAt set matches an untested server, not any diagnostic.
type ServerDiagnosticsRevision struct {
	CatalogRevision        *InventoryRevision
	LostEndpoints          []string
	RecoveringSingle       bool
	UpdatedAt              time.Time
	ConfigurationUpdatedAt time.Time
	LastTestedAt           *time.Time
	MatchLastTestedAt      bool
	UnchangedHealth        bool
	WithdrawStorage        bool
}

func (p *Pool) CreateServer(ctx context.Context, record ServerRecord) (ServerRecord, error) {
	if record.ID == uuid.Nil || record.EnvironmentID == uuid.Nil || record.ProviderID == "" || record.TargetKey == "" {
		return ServerRecord{}, ErrServerNotFound
	}
	normalizeServerStorage(&record)
	var created ServerRecord
	err := p.InTransaction(ctx, func(ctx context.Context) error {
		var err error
		if err := checkNewConnection(ctx, p.transaction(ctx).sql, record); err != nil {
			return err
		}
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
			if err := p.CheckDNSDispatch(ctx, id, ""); err != nil {
				return err
			}
			if _, err := dbConn.NewDelete().Model((*TransferListener)(nil)).Where("server_id = ?", id).Exec(ctx); err != nil {
				return queryError("remove outdated transfer listeners", err)
			}
			update := dbConn.NewUpdate().Model((*ServerRecord)(nil)).
				Where("id = ? AND target_key = ?", id, binding.ExpectedTargetKey).
				Set("configuration_updated_at = ?", p.dbTime(configuredAt))
			if len(binding.Members) > 0 {
				update.Set("members = ?", binding.Members).Set("storage_confirmed = FALSE")
			} else {
				update.Set("invalid_binding = ?", binding.Invalid).
					Set("discovered_daemon_type = NULL, discovered_version = NULL")
				if !binding.Invalid {
					update.Set("settings = ?", binding.Settings)
				}
			}
			if binding.Invalid || len(binding.Members) > 0 {
				update.Set("last_test_status = 'failed', last_test_code = 'invalid_server'").
					Set("last_tested_at = ?", p.dbTime(configuredAt))
			} else {
				update.Set("last_test_status = NULL, last_test_code = NULL, last_tested_at = NULL")
			}
			var row ServerRecord
			if err := update.Returning("id, provider_id, target_key").Scan(ctx, &row); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrServerChanged
				}
				return queryError("update DNS connection binding", err)
			}
			if len(binding.Members) > 0 {
				if err := p.suspendAliases(ctx, dbConn, row); err != nil {
					return err
				}
			}
			if err := resetServerWork(ctx, dbConn, id, false); err != nil {
				return err
			}
		}
		return nil
	})
}

func (p *Pool) DeleteServer(ctx context.Context, environmentID, id uuid.UUID) error {
	return p.InTransaction(ctx, func(ctx context.Context) error {
		if err := p.CheckDNSDispatch(ctx, id, ""); err != nil {
			return err
		}
		if err := p.deleteServer(ctx, environmentID, id); err != nil {
			return err
		}
		_, err := p.transaction(ctx).sql.ExecContext(ctx, "DELETE FROM storage_bindings WHERE NOT EXISTS (SELECT 1 FROM servers s WHERE s.provider_id = storage_bindings.provider_id AND s.target_key = storage_bindings.target_key)")
		if err != nil {
			return queryError("release retired storage", err)
		}
		return nil
	})
}

func (p *Pool) deleteServer(ctx context.Context, environmentID, id uuid.UUID) error {
	if environmentID == uuid.Nil || id == uuid.Nil {
		return ErrServerNotFound
	}
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	var retired ServerRecord
	err = dbConn.NewDelete().Model((*ServerRecord)(nil)).Where("id = ? AND environment_id = ?", id, environmentID).
		Returning("provider_id, target_key, members").Scan(ctx, &retired)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrServerNotFound
	}
	if err != nil {
		return queryError("delete DNS connection", err)
	}
	if len(retired.Members) > 1 {
		var remaining []ServerRecord
		if err := dbConn.NewSelect().Model(&remaining).Column("members", "target_key").
			Where("provider_id = ? AND target_key = ?", retired.ProviderID, retired.TargetKey).Scan(ctx); err != nil {
			return queryError("check remaining storage aliases", err)
		}
		if !validStorageGroup(remaining) {
			return ErrServerConflict
		}
	}
	return p.retireZoneContexts(ctx, retired.ProviderID, retired.TargetKey)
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
		Set("invalid_binding = FALSE").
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
		if len(record.Members) != 0 && (!expected.UnchangedHealth || len(expected.LostEndpoints) > 0) {
			if err = p.lockStorageAliases(ctx, record.ID); err != nil {
				return err
			}
		}
		disputed := !expected.UnchangedHealth && record.StorageMismatch()
		if before := expected.CatalogRevision; disputed && before != nil {
			// Dispatch holds the same registration locks when advancing the
			// inventory revision. A crossed comparison is inconclusive.
			current, err := p.InventoryRevisions(ctx, []uuid.UUID{record.ID})
			if err != nil {
				return err
			}
			if before.Suppressed || current[record.ID] != *before {
				return ErrServerChanged
			}
		}
		if expected.RecoveringSingle || disputed {
			var aliases []ServerRecord
			if err := p.transaction(ctx).sql.NewSelect().Model(&aliases).
				Column("id", "storage_confirmed", "members").
				Where("provider_id = ? AND target_key = ? AND id <> ?", record.ProviderID, record.TargetKey, record.ID).
				Scan(ctx); err != nil {
				return queryError("check returning DNS endpoint", err)
			}
			// Keep the first disagreement as the recovery point. If two
			// registrations recorded it, each would block the other.
			if disputed && slices.ContainsFunc(aliases, ServerRecord.StorageMismatch) {
				// Publication by another registration invalidated this probe.
				// Startup must reload the now-suspended registration.
				return ErrServerChanged
			}
			if expected.RecoveringSingle && !canConfirmStorage(record, aliases) {
				record.LastTestStatus, record.LastTestCode = new("failed"), new("validation_pending")
				record.Members[0].LastTestStatus, record.Members[0].LastTestCode = record.LastTestStatus, record.LastTestCode
			}
		}
		row, err = p.updateServerDiagnostics(ctx, record, expected)
		if err != nil {
			return err
		}
		tx := p.transaction(ctx).sql
		if !expected.UnchangedHealth || len(expected.LostEndpoints) > 0 {
			if err := p.excludeEndpoints(ctx, tx, row, expected.LostEndpoints); err != nil {
				return err
			}
		}
		if expected.UnchangedHealth {
			return nil
		}
		if len(row.Members) > 0 {
			// An alias of a rejected peer cannot independently prove it still
			// reaches the trusted store. Retain the survivor on this registration.
			if expected.WithdrawStorage || row.StorageMismatch() {
				if err := p.suspendAliases(ctx, tx, row); err != nil {
					return err
				}
				// There is no trustworthy way to attribute the previous
				// catalog to the survivor. Withdraw it and relist.
				return resetServerWork(ctx, tx, row.ID, true)
			}
			if row.StorageConfirmed && row.LastTestStatus != nil && *row.LastTestStatus == "passed" {
				return recheckServerWork(ctx, tx, row.ID)
			}
		}
		return resetServerWork(ctx, tx, row.ID, true)
	})
	if err != nil {
		return ServerRecord{}, err
	}
	return row, nil
}

// A credential failure stays local while the group has a trusted route.
// Losing the last one also blocks singleton aliases until the group recovers.
func (p *Pool) excludeEndpoints(ctx context.Context, tx bun.IDB, source ServerRecord, lost []string) error {
	noSurvivor := func(r ServerRecord) bool {
		return r.StorageConfirmed && len(r.Members) > 1 && !slices.ContainsFunc(r.Members, func(m ServerEndpoint) bool {
			return m.Eligible() && !slices.Contains(lost, m.TargetKey)
		})
	}
	pending := noSurvivor(source)
	if !pending && len(lost) == 0 {
		return nil
	}
	var aliases []ServerRecord
	if err := tx.NewSelect().Model(&aliases).
		Where("provider_id = ? AND target_key = ? AND id <> ? AND storage_confirmed", source.ProviderID, source.TargetKey, source.ID).
		Order("id").Scan(ctx); err != nil {
		return queryError("read aliases of unavailable endpoint", err)
	}
	// Physical loss may itself have been reported through an alias.
	pending = pending || slices.ContainsFunc(aliases, noSurvivor)
	for _, alias := range aliases {
		var reason *string
		survivor := false
		for i := range alias.Members {
			m := &alias.Members[i]
			unavailable := slices.Contains(lost, m.TargetKey)
			if m.Eligible() && (pending || unavailable) {
				code := "validation_pending"
				if unavailable {
					code = "unavailable"
				}
				m.RouteRevision++
				m.LastTestedAt = source.LastTestedAt
				m.LastTestStatus, m.LastTestCode = new("failed"), &code
				reason = &code
			}
			survivor = survivor || m.Eligible()
		}
		if reason == nil {
			continue
		}
		expected := ServerDiagnosticsRevision{UpdatedAt: alias.UpdatedAt, ConfigurationUpdatedAt: alias.ConfigurationUpdatedAt}
		alias.LastTestedAt = source.LastTestedAt
		if !survivor {
			alias.LastTestStatus, alias.LastTestCode = new("failed"), reason
			if alias.StorageMismatch() {
				alias.StorageConfirmed, alias.LastTestCode = false, new("storage_mismatch")
			}
		}
		if _, err := p.updateServerDiagnostics(ctx, alias, expected); err != nil {
			return err
		}
		if survivor {
			if err := recheckServerWork(ctx, tx, alias.ID); err != nil {
				return err
			}
		} else if err := resetServerWork(ctx, tx, alias.ID, true); err != nil {
			return err
		}
	}
	return nil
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
	if len(record.Members) > 0 {
		update.Set("members = ?", record.Members).Set("storage_confirmed = ?", record.StorageConfirmed).Where("updated_at = ?", p.dbTime(expected.UpdatedAt))
	}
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
