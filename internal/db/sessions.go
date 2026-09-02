package db

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
)

var (
	ErrInvalidCleanup     = errors.New("invalid authentication cleanup batch")
	ErrLoginStateNotFound = errors.New("login state not found")
	ErrSessionNotFound    = errors.New("session not found")
	ErrBrowserFlowChanged = errors.New("browser login flow changed")
)

// Cleanup operations have a hard batch cap even for internal callers.
func (p *Pool) DeleteExpiredLoginStates(ctx context.Context, now time.Time, limit int) (int64, error) {
	if limit <= 0 || limit > 256 {
		return 0, ErrInvalidCleanup
	}
	count, err := p.queries(ctx).DeleteExpiredLoginStates(ctx, sqlc.DeleteExpiredLoginStatesParams{ExpiresAt: timestamptz(now), Limit: int32(limit)})
	if err != nil {
		return 0, &Error{Operation: "clean expired login states", Kind: ErrQuery, cause: err}
	}
	return count, nil
}

func (p *Pool) DeleteExpiredSessions(ctx context.Context, now time.Time, limit int) (int64, error) {
	if limit <= 0 || limit > 256 {
		return 0, ErrInvalidCleanup
	}
	count, err := p.queries(ctx).DeleteExpiredSessions(ctx, sqlc.DeleteExpiredSessionsParams{ExpiresAt: timestamptz(now), Limit: int32(limit)})
	if err != nil {
		return 0, &Error{Operation: "clean expired sessions", Kind: ErrQuery, cause: err}
	}
	return count, nil
}

func (p *Pool) DeleteUnusedBrowserFlows(ctx context.Context, updatedBefore, now time.Time, limit int) (int64, error) {
	if limit <= 0 || limit > 256 {
		return 0, ErrInvalidCleanup
	}
	count, err := p.queries(ctx).DeleteUnusedBrowserFlows(ctx, sqlc.DeleteUnusedBrowserFlowsParams{
		UpdatedAt: timestamptz(updatedBefore), ExpiresAt: timestamptz(now), Limit: int32(limit),
	})
	if err != nil {
		return 0, &Error{Operation: "clean unused browser flows", Kind: ErrQuery, cause: err}
	}
	return count, nil
}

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
	generation, err := p.queries(ctx).EnsureBrowserFlow(ctx, sqlc.EnsureBrowserFlowParams{FlowHash: flowHash, UpdatedAt: timestamptz(now)})
	if err != nil {
		return 0, &Error{Operation: "ensure browser flow", Kind: ErrQuery, cause: err}
	}
	return generation, nil
}

func (p *Pool) CreateLoginState(ctx context.Context, state LoginStateRecord) error {
	err := p.queries(ctx).CreateLoginState(ctx, sqlc.CreateLoginStateParams{
		StateHash: state.StateHash, Nonce: state.Nonce,
		PkceVerifierCiphertext: state.PKCEVerifierCiphertext,
		PkceVerifierNonce:      state.PKCEVerifierNonce, ReturnPath: state.ReturnPath,
		BindingHash:     state.BindingHash,
		BrowserFlowHash: state.BrowserFlowHash, FlowGeneration: state.FlowGeneration,
		ExpiresAt: timestamptz(state.ExpiresAt),
	})
	if err != nil {
		return &Error{Operation: "create login state", Kind: ErrQuery, cause: err}
	}
	return nil
}

func (p *Pool) ConsumeLoginState(ctx context.Context, stateHash, bindingHash, flowHash []byte, now time.Time) (PendingLogin, error) {
	state, err := p.queries(ctx).ConsumeLoginState(ctx, sqlc.ConsumeLoginStateParams{
		StateHash: stateHash, BindingHash: bindingHash, BrowserFlowHash: flowHash, ExpiresAt: timestamptz(now),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return PendingLogin{}, ErrLoginStateNotFound
	}
	if err != nil {
		return PendingLogin{}, &Error{Operation: "consume login state", Kind: ErrQuery, cause: err}
	}
	return PendingLogin{
		Nonce: state.Nonce, PKCEVerifierCiphertext: state.PkceVerifierCiphertext,
		PKCEVerifierNonce: state.PkceVerifierNonce, ReturnPath: state.ReturnPath,
		FlowGeneration: state.FlowGeneration,
	}, nil
}

// CreateSessionForBrowserFlow and LogoutBrowserFlow serialize callback
// completion and logout on the same browser-flow row.
func (p *Pool) CreateSessionForBrowserFlow(ctx context.Context, session SessionRecord, generation int64) error {
	tx, err := p.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	txContext := WithTransaction(ctx, tx)
	current, err := p.queries(txContext).LockBrowserFlow(txContext, session.BrowserFlowHash)
	if err != nil {
		return &Error{Operation: "lock browser flow", Kind: ErrQuery, cause: err}
	}
	if current != generation {
		return ErrBrowserFlowChanged
	}
	inserted, err := p.queries(txContext).CreateSession(txContext, sqlc.CreateSessionParams{
		TokenHash: session.TokenHash, UserID: uuidParam(session.UserID), CsrfSecret: session.CSRFSecret,
		ExpiresAt: timestamptz(session.ExpiresAt), DexSessionID: session.DexSessionID, BrowserFlowHash: session.BrowserFlowHash,
	})
	if err == nil && inserted == 0 {
		err = pgx.ErrNoRows
	}
	if err != nil {
		return &Error{Operation: "create session", Kind: ErrQuery, cause: err}
	}
	return tx.Commit(ctx)
}

func (p *Pool) LogoutBrowserFlow(ctx context.Context, flowHash []byte, now time.Time) error {
	tx, err := p.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	txContext := WithTransaction(ctx, tx)
	queries := p.queries(txContext)
	updated, err := queries.IncrementBrowserFlowGeneration(txContext, sqlc.IncrementBrowserFlowGenerationParams{FlowHash: flowHash, UpdatedAt: timestamptz(now)})
	if err == nil && updated != 1 {
		err = pgx.ErrNoRows
	}
	if err != nil {
		return &Error{Operation: "advance browser flow", Kind: ErrQuery, cause: err}
	}
	// A separate statement sees sessions committed while the update waited for the flow lock.
	if err := queries.DeleteBrowserFlowSessions(txContext, flowHash); err != nil {
		return &Error{Operation: "revoke browser flow sessions", Kind: ErrQuery, cause: err}
	}
	return tx.Commit(ctx)
}

func (p *Pool) SessionByTokenHash(ctx context.Context, tokenHash []byte) (SessionBinding, UserRecord, error) {
	row, err := p.queries(ctx).GetSessionByTokenHash(ctx, tokenHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return SessionBinding{}, UserRecord{}, ErrSessionNotFound
	}
	if err != nil {
		return SessionBinding{}, UserRecord{}, &Error{Operation: "load session", Kind: ErrQuery, cause: err}
	}
	return SessionBinding{
		CSRFSecret: row.CsrfSecret, DexSessionID: row.DexSessionID, BrowserFlowHash: row.BrowserFlowHash,
	}, userRecord(row.IzenaUser), nil
}

// DeleteUserSessions removes the application bindings for a user.
func (p *Pool) DeleteUserSessions(ctx context.Context, userID uuid.UUID) error {
	if userID == uuid.Nil {
		return ErrSessionNotFound
	}
	if err := p.queries(ctx).DeleteUserSessions(ctx, uuidParam(userID)); err != nil {
		return &Error{Operation: "revoke user sessions", Kind: ErrQuery, cause: err}
	}
	return nil
}
