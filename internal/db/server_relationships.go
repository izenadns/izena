package db

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// Members hold the physical routes of a shared registration. Credentials stay
// sealed with the original endpoint ID, including when its old URL is retired.
type ServerEndpoint struct {
	// Advance only on exclusion, so routine probes do not invalidate reads.
	RouteRevision                uint64 `json:",omitempty"`
	InvalidBinding               bool   `json:",omitempty"`
	ID                           uuid.UUID
	Name                         string
	TargetKey                    string
	Settings                     map[string]string
	EncryptedSecrets             map[string]ServerSecret
	LastTestStatus, LastTestCode *string
	LastTestedAt                 *time.Time
}

func (r ServerRecord) Endpoint() ServerEndpoint {
	return ServerEndpoint{ID: r.ID, Name: r.Name, TargetKey: r.TargetKey, InvalidBinding: r.InvalidBinding, Settings: r.Settings,
		EncryptedSecrets: r.EncryptedSecrets, LastTestStatus: r.LastTestStatus, LastTestCode: r.LastTestCode, LastTestedAt: r.LastTestedAt}
}

func (r ServerRecord) MembersOrSelf() []ServerEndpoint {
	if len(r.Members) > 0 {
		return r.Members
	}
	return []ServerEndpoint{r.Endpoint()}
}

// A managed route needs a confirmed store and a passing probe. A direct
// connection can be used without a probe, but never with invalid settings.
func (r ServerRecord) EligibleEndpoints() []ServerEndpoint {
	if len(r.Members) == 0 && !r.InvalidBinding {
		return []ServerEndpoint{r.Endpoint()}
	}
	if !r.StorageConfirmed {
		return nil
	}
	var routes []ServerEndpoint
	for _, m := range r.Members {
		if m.Eligible() {
			routes = append(routes, m)
		}
	}
	return routes
}

func (r ServerRecord) IsRouteEligible(id uuid.UUID) bool {
	_, ok := r.EligibleRouteRevision(id)
	return ok
}

// Exclusion changes the revision, even if a probe re-admits the endpoint
// before an in-flight operation checks it again.
func (r ServerRecord) EligibleRouteRevision(id uuid.UUID) (uint64, bool) {
	for _, m := range r.EligibleEndpoints() {
		if m.ID == id {
			return m.RouteRevision, true
		}
	}
	return 0, false
}

func (m ServerEndpoint) Eligible() bool {
	return !m.InvalidBinding && m.LastTestStatus != nil && *m.LastTestStatus == "passed"
}

// Keep the selected endpoint eligible through dispatch or publication.
func (p *Pool) checkRoute(ctx context.Context, q bun.Tx, id, endpoint uuid.UUID, revision uint64) error {
	if endpoint == uuid.Nil {
		return nil
	}
	var r ServerRecord
	query := q.NewSelect().Model(&r).Where("id = ?", id)
	if p.engine == enginePostgres {
		query.For("SHARE")
	}
	if err := query.Scan(ctx); err != nil {
		return queryError("check DNS route", err)
	}
	if rev, eligible := r.EligibleRouteRevision(endpoint); !eligible || rev != revision {
		return ErrServerChanged
	}
	return nil
}

func (r ServerRecord) StorageMismatch() bool {
	for _, m := range r.Members {
		if m.LastTestCode != nil && *m.LastTestCode == "storage_mismatch" {
			return true
		}
	}
	return false
}

// Health publication may affect multiple aliases. Acquire the registration
// rows in one order before touching work or read claims on any of them.
func (p *Pool) lockStorageAliases(ctx context.Context, id uuid.UUID) error {
	if p.engine != enginePostgres {
		return nil
	}
	err := p.execBound(ctx, `SELECT id FROM servers
		WHERE (provider_id, target_key) = (SELECT provider_id, target_key FROM servers WHERE id = $1)
		ORDER BY id FOR NO KEY UPDATE`, id)
	return queryError("lock DNS storage registrations", err)
}

// One registration compares all physical endpoints. An alias can have its
// own credentials, but must name a member of that same set.
func validStorageGroup(rows []ServerRecord) bool {
	if len(rows) < 2 {
		return true
	}
	var members []ServerEndpoint
	for _, row := range rows {
		if len(row.Members) > 1 {
			if members != nil {
				return false
			}
			members = row.Members
		}
	}
	if members == nil {
		members = rows[0].MembersOrSelf()
	}
	for _, row := range rows {
		if len(row.Members) <= 1 {
			key := row.MembersOrSelf()[0].TargetKey
			if !slices.ContainsFunc(members, func(m ServerEndpoint) bool { return m.TargetKey == key }) {
				return false
			}
		}
	}
	return true
}

// Only the registration comparing the whole set can readmit a physical
// endpoint. Success with a second credential cannot settle a dispute.
func canConfirmStorage(next ServerRecord, aliases []ServerRecord) bool {
	for _, alias := range aliases {
		if alias.ID == next.ID {
			continue
		}
		if alias.StorageMismatch() {
			return false
		}
		if len(next.Members) == 1 && len(alias.Members) > 1 {
			if !alias.StorageConfirmed || !slices.ContainsFunc(alias.Members, func(m ServerEndpoint) bool {
				return m.Eligible() && m.TargetKey == next.Members[0].TargetKey
			}) {
				return false
			}
		}
	}
	return true
}

type TransferListener struct {
	bun.BaseModel `bun:"table:transfer_listeners"`
	EnvironmentID uuid.UUID
	ServerID      uuid.UUID
	Address       string
}

// ActiveSharedServers returns only registrations whose saved health could
// admit a request immediately after a restart.
func (p *Pool) ActiveSharedServers(ctx context.Context) ([]ServerRecord, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var rows []ServerRecord
	err = q.NewSelect().Model(&rows).Where("storage_confirmed AND last_test_status = 'passed'").Order("id").Scan(ctx)
	return rows, queryError("list shared DNS connections", err)
}

// A nil server list includes every listener in scope. An empty list includes none.
func (p *Pool) TransferListeners(ctx context.Context, env uuid.UUID, serverIDs []uuid.UUID) ([]TransferListener, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var listeners []TransferListener
	sel := q.NewSelect().Model(&listeners).Order("address")
	if env != uuid.Nil {
		sel.Where("environment_id = ?", env)
	}
	if serverIDs != nil {
		sel.Where("server_id IN (?)", bun.List(serverIDs))
	}
	if err := sel.Scan(ctx); err != nil {
		return nil, queryError("read transfer listeners", err)
	}
	return listeners, nil
}

func (p *Pool) ReplaceTransferListeners(ctx context.Context, env, server uuid.UUID, addresses []string) error {
	return p.InTransaction(ctx, func(ctx context.Context) error {
		tx := p.transaction(ctx).sql
		if _, err := tx.NewDelete().Model((*TransferListener)(nil)).Where("environment_id = ? AND server_id = ?", env, server).Exec(ctx); err != nil {
			return queryError("remove transfer listeners", err)
		}
		if len(addresses) == 0 {
			return nil
		}
		rows := make([]TransferListener, len(addresses))
		for i, addr := range addresses {
			rows[i] = TransferListener{EnvironmentID: env, ServerID: server, Address: addr}
		}
		if _, err := tx.NewInsert().Model(&rows).Exec(ctx); err != nil {
			err = queryError("save transfer listeners", err)
			if errors.Is(err, ErrUnique) {
				return ErrServerConflict
			}
			return err
		}
		return nil
	})
}

// Known URLs must be added through the storage owner, who can compare
// the new connection against an eligible peer before restoring a route.
func checkNewConnection(ctx context.Context, q bun.IDB, r ServerRecord) error {
	known, err := q.NewSelect().Table("storage_bindings").Where("provider_id = ? AND endpoint_key = ?", r.ProviderID, r.TargetKey).Exists(ctx)
	if err != nil {
		return queryError("check existing storage binding", err)
	}
	if known {
		return ErrServerConflict
	}
	return nil
}

// A probe can commit after attachment was validated but before the
// registration locks were acquired.
func diagnosticsChanged(current, expected ServerRecord) bool {
	return current.LastTestedAt != nil && (expected.LastTestedAt == nil || !current.LastTestedAt.Equal(*expected.LastTestedAt))
}

// The caller holds the exclusive configuration lock through commit.
func (p *Pool) SaveMembers(ctx context.Context, next ServerRecord) error {
	return p.InTransaction(ctx, func(ctx context.Context) error {
		tx := p.transaction(ctx).sql
		if len(next.Members) == 0 {
			return ErrInvalidServer
		}
		if err := p.CheckDNSDispatch(ctx, next.ID, ""); err != nil {
			return err
		}
		var aliases []ServerRecord
		sel := tx.NewSelect().Model(&aliases).Where("provider_id = ? AND target_key = ?", next.ProviderID, next.TargetKey).Order("id")
		if p.engine == enginePostgres {
			sel.For("UPDATE")
		}
		if err := sel.Scan(ctx); err != nil {
			return queryError("read storage aliases", err)
		}
		for _, m := range next.Members {
			// A direct addition cannot silently take ownership of another connection.
			if m.TargetKey != next.TargetKey {
				exists, err := tx.NewSelect().Table("servers").Where("provider_id = ? AND target_key = ?", next.ProviderID, m.TargetKey).Exists(ctx)
				if err != nil {
					return queryError("check existing endpoint", err)
				}
				if exists {
					return ErrServerConflict
				}
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO storage_bindings (provider_id,endpoint_key,target_key) VALUES (?,?,?) ON CONFLICT (provider_id,endpoint_key) DO NOTHING", next.ProviderID, m.TargetKey, next.TargetKey); err != nil {
				return queryError("bind DNS endpoint", err)
			}
			bound, err := tx.NewSelect().Table("storage_bindings").Where("provider_id = ? AND endpoint_key = ? AND target_key = ?", next.ProviderID, m.TargetKey, next.TargetKey).Exists(ctx)
			if err != nil {
				return queryError("verify storage identity", err)
			}
			if !bound {
				return ErrServerConflict
			}
		}
		now := time.Now().UTC()
		withdraw := false
		for i, r := range aliases {
			switch {
			case r.ID == next.ID:
				recovering := len(r.Members) == 1 && !r.Members[0].Eligible() && next.Members[0].Eligible()
				if len(r.Members) > 0 && next.StorageConfirmed && (!r.StorageConfirmed || recovering) && !canConfirmStorage(next, aliases) {
					return ErrServerConflict
				}
				if diagnosticsChanged(r, next) {
					return ErrServerChanged
				}
				withdraw = r.StorageConfirmed && !next.StorageConfirmed
				r = next
				aliases[i] = next
				if !validStorageGroup(aliases) {
					return ErrServerConflict
				}
				r.LastTestedAt = &now
			case len(r.Members) > 0:
				continue
			case r.InvalidBinding:
				return ErrServerConflict
			default:
				r.Members = []ServerEndpoint{r.Endpoint()}
				r.StorageConfirmed = true
			}
			r.TargetKey = next.TargetKey
			r.ConfigurationUpdatedAt, r.UpdatedAt = now, now
			r.Settings, r.EncryptedSecrets = map[string]string{}, map[string]ServerSecret{}
			if _, err := tx.NewUpdate().Model(&r).Where("id = ?", r.ID).
				Column("target_key", "members", "storage_confirmed", "settings", "encrypted_secrets", "last_test_status", "last_test_code", "discovered_daemon_type", "discovered_version", "last_tested_at", "configuration_updated_at", "updated_at").
				Value("last_tested_at", "?", p.nullableDBTime(r.LastTestedAt)).
				Value("configuration_updated_at", "?", p.dbTime(now)).Value("updated_at", "?", p.dbTime(now)).Exec(ctx); err != nil {
				return queryError("save DNS member routes", err)
			}
			if err := resetServerWork(ctx, tx, r.ID, false); err != nil {
				return err
			}
		}
		if withdraw {
			return p.suspendAliases(ctx, tx, next)
		}
		next.LastTestedAt = &now
		return p.excludeEndpoints(ctx, tx, next, nil)
	})
}

// Withdrawing storage assurance blocks every known alias.
func (p *Pool) suspendAliases(ctx context.Context, tx bun.IDB, r ServerRecord) error {
	var ids []uuid.UUID
	err := tx.NewUpdate().Model((*ServerRecord)(nil)).
		Set("storage_confirmed = FALSE, last_test_status = 'failed', last_test_code = 'storage_unconfirmed'").
		Set("last_tested_at = ?", p.dbTime(time.Now().UTC())).
		Where("provider_id = ? AND target_key = ? AND id <> ? AND storage_confirmed", r.ProviderID, r.TargetKey, r.ID).
		Returning("id").Scan(ctx, &ids)
	if err != nil {
		return queryError("suspend shared storage", err)
	}
	for _, id := range ids {
		if err := resetServerWork(ctx, tx, id, true); err != nil {
			return err
		}
	}
	return nil
}

// An endpoint label has no bearing on the connection or its cached data.
func (p *Pool) RenameMember(ctx context.Context, r ServerRecord) error {
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	update := q.NewUpdate().Model((*ServerRecord)(nil)).
		Set("members = ?", r.Members).Set("updated_at = ?", p.dbTime(time.Now().UTC())).
		Where("id = ? AND updated_at = ?", r.ID, p.dbTime(r.UpdatedAt))
	if r.LastTestedAt != nil {
		update.Where("last_tested_at = ?", p.dbTime(*r.LastTestedAt))
	}
	res, err := update.Exec(ctx)
	if err != nil {
		return queryError("rename DNS endpoint", err)
	}
	count, err := res.RowsAffected()
	if err != nil {
		return queryError("rename DNS endpoint", err)
	}
	if count == 0 {
		return ErrServerChanged
	}
	return nil
}
