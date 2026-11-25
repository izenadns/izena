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
	ErrLoginStateNotFound = errors.New("login state not found")
	ErrSessionNotFound    = errors.New("session not found")
)

// LoginStateRecord is the database representation of a pending OIDC login.
// The state and browser flow are stored as hashes.
type LoginStateRecord struct {
	StateHash       []byte
	ReturnPath      string
	BrowserFlowHash []byte
	ExpiresAt       time.Time
}

// SessionRecord binds a Dex session to the application user and CSRF secret.
type SessionRecord struct {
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

func (p *Pool) CreateLoginState(ctx context.Context, state LoginStateRecord) error {
	err := p.execBound(ctx, `
		insert into login_states (state_hash, return_path, browser_flow_hash, expires_at)
		values ($1, $2, $3, $4)`,
		state.StateHash, state.ReturnPath, state.BrowserFlowHash, p.dbTime(state.ExpiresAt))
	return queryError("create login state", err)
}

func (p *Pool) ConsumeLoginState(ctx context.Context, stateHash, flowHash []byte, now time.Time) (string, error) {
	var returnPath string
	err := p.scanBound(ctx, `
		delete from login_states where state_hash = $1 and browser_flow_hash = $2 and expires_at > $3
		returning return_path`,
		[]any{stateHash, flowHash, p.dbTime(now)},
		&returnPath)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrLoginStateNotFound
	}
	return returnPath, queryError("consume login state", err)
}

func (p *Pool) CreateSession(ctx context.Context, session SessionRecord) error {
	query := `insert into sessions (dex_session_id, user_id, csrf_secret, expires_at, browser_flow_hash)
		select $1, id, $3, $4, $5 from users where id = $2 and status = 'active'`
	if p.engine == enginePostgres {
		query += " for share"
	}
	return p.inTransaction(ctx, func(ctx context.Context) error {
		if err := p.execBound(ctx, "delete from sessions where browser_flow_hash = $1 and dex_session_id <> $2", session.BrowserFlowHash, session.DexSessionID); err != nil {
			return queryError("clear previous browser binding", err)
		}
		var ownerID uuid.UUID
		// A repeated callback for the same native session retains its CSRF secret.
		err := p.scanBound(ctx, query+`
			on conflict (dex_session_id) do update set browser_flow_hash = excluded.browser_flow_hash
			where sessions.user_id = excluded.user_id returning user_id`,
			[]any{session.DexSessionID, session.UserID, session.CSRFSecret, p.dbTime(session.ExpiresAt), session.BrowserFlowHash}, &ownerID)
		return queryError("create session", err)
	})
}

// LogoutBrowserFlow invalidates bindings and any pending callbacks from the
// browser. The caller holds the same lock as login completion.
func (p *Pool) LogoutBrowserFlow(ctx context.Context, flowHash []byte) error {
	return p.inTransaction(ctx, func(ctx context.Context) error {
		if err := p.execBound(ctx, "delete from login_states where browser_flow_hash = $1", flowHash); err != nil {
			return queryError("revoke pending logins", err)
		}
		err := p.execBound(ctx, "delete from sessions where browser_flow_hash = $1", flowHash)
		return queryError("revoke browser flow sessions", err)
	})
}

// SessionBinding returns browser identity fields for the named Dex session.
// A browser flow hash lets logout fall back to the last completed binding.
func (p *Pool) SessionBinding(ctx context.Context, id string, flowHash []byte) (SessionBinding, UserRecord, error) {
	lookup, args := "session.dex_session_id = $1", []any{id}
	if flowHash != nil {
		lookup += " or session.browser_flow_hash = $2 order by session.dex_session_id = $1 desc limit 1"
		args = append(args, flowHash)
	}
	var binding SessionBinding
	var user UserRecord
	err := p.scanBound(ctx, `
		select session.csrf_secret, session.dex_session_id, session.browser_flow_hash,
			owner.id, owner.email, owner.display_name, owner.status, owner.must_change_password,
			coalesce(owner.identity_provider, ''), owner.identity_provider_kind
		from sessions as session
		join users as owner on owner.id = session.user_id and owner.status = 'active'
		where `+lookup, args,
		&binding.CSRFSecret, &binding.DexSessionID, &binding.BrowserFlowHash,
		&user.ID, &user.Email, &user.DisplayName, &user.Status, &user.MustChangePassword,
		&user.IdentityProvider, &user.IdentityProviderKind)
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

// CleanupAuthenticationMetadata removes a bounded batch of expired app rows.
func (p *Pool) CleanupAuthenticationMetadata(ctx context.Context, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	cutoff := p.dbTime(now)
	return errors.Join(
		p.deleteExpiredMetadata(ctx, dbConn, "login_states", "state_hash", "expires_at", cutoff),
		p.deleteExpiredMetadata(ctx, dbConn, "sessions", "dex_session_id", "expires_at", cutoff),
		p.deleteExpiredMetadata(ctx, dbConn, "authentication_admission", "bucket", "window_end", p.admissionCleanupCutoff()),
	)
}

func (p *Pool) deleteExpiredMetadata(ctx context.Context, dbConn bun.IDB, table, key, expiry string, cutoff any) error {
	rows := dbConn.NewSelect().Table(table).Column(key).
		Where("? <= ?", bun.Ident(expiry), cutoff).Order(expiry).Limit(256)
	if p.engine == enginePostgres {
		rows.For("UPDATE SKIP LOCKED")
	}
	_, err := dbConn.NewDelete().Table(table).Where("? IN (?)", bun.Ident(key), rows).Exec(ctx)
	return queryError("clean expired "+table, err)
}
