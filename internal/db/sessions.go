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
	ErrInvalidCleanup     = errors.New("invalid authentication cleanup batch")
	ErrLoginStateNotFound = errors.New("login state not found")
	ErrSessionNotFound    = errors.New("session not found")
	ErrBrowserFlowChanged = errors.New("browser login flow changed")
)

// LoginStateRecord is the database representation of a pending OIDC login.
// The state and PKCE verifier are stored only as hashes/ciphertext.
type LoginStateRecord struct {
	StateHash              []byte
	Nonce                  []byte
	PKCEVerifierCiphertext []byte
	PKCEVerifierNonce      []byte
	ReturnPath             string
	BindingHash            []byte
	BrowserFlowHash        []byte
	FlowGeneration         int64
	ExpiresAt              time.Time
}

type PendingLogin struct {
	Nonce                  []byte
	PKCEVerifierCiphertext []byte
	PKCEVerifierNonce      []byte
	ReturnPath             string
	FlowGeneration         int64
}

// SessionRecord is the database representation of a browser session. The
// plaintext session token is never part of this type; only its hash is stored.
type SessionRecord struct {
	TokenHash       []byte
	UserID          uuid.UUID
	CSRFSecret      []byte
	ExpiresAt       time.Time
	DexSessionID    string
	BrowserFlowHash []byte
}

type SessionBinding struct {
	CSRFSecret      []byte
	DexSessionID    string
	BrowserFlowHash []byte
}

func (p *Pool) EnsureBrowserFlow(ctx context.Context, flowHash []byte, now time.Time) (int64, error) {
	var generation int64
	err := p.scanBound(ctx, `
		insert into browser_flows (flow_hash, updated_at) values ($1, $2)
		on conflict (flow_hash) do update set updated_at = excluded.updated_at
		returning generation`, []any{flowHash, p.dbTime(now)}, &generation)
	return generation, queryError("ensure browser flow", err)
}

func (p *Pool) CreateLoginState(ctx context.Context, state LoginStateRecord) error {
	err := p.execBound(ctx, `
		insert into login_states (state_hash, nonce, pkce_verifier_ciphertext, pkce_verifier_nonce,
			return_path, binding_hash, browser_flow_hash, flow_generation, expires_at)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		state.StateHash, state.Nonce, state.PKCEVerifierCiphertext, state.PKCEVerifierNonce,
		state.ReturnPath, state.BindingHash, state.BrowserFlowHash, state.FlowGeneration, p.dbTime(state.ExpiresAt))
	return queryError("create login state", err)
}

func (p *Pool) ConsumeLoginState(ctx context.Context, stateHash, bindingHash, flowHash []byte, now time.Time) (PendingLogin, error) {
	var state PendingLogin
	err := p.scanBound(ctx, `
		delete from login_states where state_hash = $1 and binding_hash = $2 and browser_flow_hash = $3 and expires_at > $4
		returning nonce, pkce_verifier_ciphertext, pkce_verifier_nonce, return_path, flow_generation`,
		[]any{stateHash, bindingHash, flowHash, p.dbTime(now)},
		&state.Nonce, &state.PKCEVerifierCiphertext, &state.PKCEVerifierNonce, &state.ReturnPath, &state.FlowGeneration)
	if errors.Is(err, sql.ErrNoRows) {
		return PendingLogin{}, ErrLoginStateNotFound
	}
	return state, queryError("consume login state", err)
}

// CreateSessionForBrowserFlow and LogoutBrowserFlow serialize callback
// completion and logout on the same browser-flow row.
func (p *Pool) CreateSessionForBrowserFlow(ctx context.Context, session SessionRecord, generation int64) error {
	return p.inTransaction(ctx, func(ctx context.Context) error {
		flow := "select generation from browser_flows where flow_hash = $1"
		owner := "select id from users where id = $1 and status = 'active'"
		if p.engine == enginePostgres {
			flow += " for update"
			owner += " for share"
		}
		var current int64
		if err := p.scanBound(ctx, flow, []any{session.BrowserFlowHash}, &current); err != nil {
			return queryError("lock browser flow", err)
		}
		if current != generation {
			return ErrBrowserFlowChanged
		}
		var ownerID uuid.UUID
		if err := p.scanBound(ctx, owner, []any{session.UserID}, &ownerID); err != nil {
			return queryError("load session owner", err)
		}
		err := p.execBound(ctx, `
			insert into sessions (token_hash, user_id, csrf_secret, expires_at, dex_session_id, browser_flow_hash)
			values ($1, $2, $3, $4, $5, $6)`, session.TokenHash, ownerID, session.CSRFSecret,
			p.dbTime(session.ExpiresAt), session.DexSessionID, session.BrowserFlowHash)
		return queryError("create session", err)
	})
}

func (p *Pool) LogoutBrowserFlow(ctx context.Context, flowHash []byte, now time.Time) error {
	return p.inTransaction(ctx, func(ctx context.Context) error {
		var generation int64
		err := p.scanBound(ctx, `
			update browser_flows set generation = generation + 1, updated_at = $2
			where flow_hash = $1 returning generation`, []any{flowHash, p.dbTime(now)}, &generation)
		if err != nil {
			return queryError("advance browser flow", err)
		}
		// A separate statement sees sessions committed while the update waited for the flow lock.
		err = p.execBound(ctx, "delete from sessions where browser_flow_hash = $1", flowHash)
		return queryError("revoke browser flow sessions", err)
	})
}

func (p *Pool) SessionByTokenHash(ctx context.Context, tokenHash []byte) (SessionBinding, UserRecord, error) {
	var binding SessionBinding
	var user UserRecord
	err := p.scanBound(ctx, `
		select session.csrf_secret, session.dex_session_id, session.browser_flow_hash,
			owner.id, owner.email, owner.normalized_email, owner.display_name, owner.status,
			owner.must_change_password, owner.created_at, owner.updated_at, owner.disabled_at,
			coalesce(owner.identity_provider, ''), owner.identity_provider_kind, owner.upstream_key
		from sessions as session
		join users as owner on owner.id = session.user_id and owner.status = 'active'
		where session.token_hash = $1`, []any{tokenHash},
		&binding.CSRFSecret, &binding.DexSessionID, &binding.BrowserFlowHash,
		&user.ID, &user.Email, &user.NormalizedEmail, &user.DisplayName, &user.Status,
		&user.MustChangePassword, &user.CreatedAt, &user.UpdatedAt, &user.DisabledAt,
		&user.IdentityProvider, &user.IdentityProviderKind, &user.UpstreamKey)
	if errors.Is(err, sql.ErrNoRows) {
		return SessionBinding{}, UserRecord{}, ErrSessionNotFound
	}
	if err != nil {
		return SessionBinding{}, UserRecord{}, queryError("load session", err)
	}
	return binding, user, nil
}

// DeleteUserSessions removes the application bindings for a user.
func (p *Pool) DeleteUserSessions(ctx context.Context, userID uuid.UUID) error {
	if userID == uuid.Nil {
		return ErrSessionNotFound
	}
	err := p.execBound(ctx, "delete from sessions where user_id = $1", userID)
	return queryError("revoke user sessions", err)
}

func (p *Pool) DeleteExpiredLoginStates(ctx context.Context, now time.Time, limit int) (int64, error) {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return 0, err
	}
	rows := dbConn.NewSelect().Table("login_states").Column("state_hash").
		Where("expires_at <= ?", p.dbTime(now)).Order("expires_at")
	count, err := p.deleteCleanupBatch(ctx, dbConn, "login_states", "state_hash", rows, limit)
	if err != nil && !errors.Is(err, ErrInvalidCleanup) {
		return 0, queryError("clean expired login states", err)
	}
	return count, err
}

func (p *Pool) DeleteExpiredSessions(ctx context.Context, now time.Time, limit int) (int64, error) {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return 0, err
	}
	rows := dbConn.NewSelect().Table("sessions").Column("token_hash").
		Where("expires_at <= ?", p.dbTime(now)).Order("expires_at")
	count, err := p.deleteCleanupBatch(ctx, dbConn, "sessions", "token_hash", rows, limit)
	if err != nil && !errors.Is(err, ErrInvalidCleanup) {
		return 0, queryError("clean expired sessions", err)
	}
	return count, err
}

func (p *Pool) DeleteUnusedBrowserFlows(ctx context.Context, updatedBefore, now time.Time, limit int) (int64, error) {
	queries, err := p.queries(ctx)
	if err != nil {
		return 0, err
	}
	states := queries.NewSelect().Table("login_states").ColumnExpr("1").
		Where("browser_flow_hash = flow.flow_hash AND expires_at > ?", p.dbTime(now))
	sessions := queries.NewSelect().Table("sessions").ColumnExpr("1").Where("browser_flow_hash = flow.flow_hash")
	rows := queries.NewSelect().TableExpr("browser_flows AS flow").Column("flow_hash").
		Where("updated_at < ?", p.dbTime(updatedBefore)).
		Where("NOT EXISTS (?)", states).Where("NOT EXISTS (?)", sessions).
		Order("updated_at")
	count, err := p.deleteCleanupBatch(ctx, queries, "browser_flows", "flow_hash", rows, limit)
	if err != nil && !errors.Is(err, ErrInvalidCleanup) {
		return 0, queryError("clean unused browser flows", err)
	}
	return count, err
}

func (p *Pool) deleteCleanupBatch(ctx context.Context, dbConn bun.IDB, table, key string, rows *bun.SelectQuery, limit int) (int64, error) {
	if limit <= 0 || limit > 256 {
		return 0, ErrInvalidCleanup
	}
	rows.Limit(int64(limit))
	if p.engine == enginePostgres {
		rows.For("UPDATE SKIP LOCKED")
	}
	result, err := dbConn.NewDelete().Table(table).Where("? IN (?)", bun.Ident(key), rows).Exec(ctx)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
