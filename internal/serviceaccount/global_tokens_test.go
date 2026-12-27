package serviceaccount

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type globalTokenTestAccounts struct {
	GlobalRepository
	account db.ServiceAccountRecord
}

func (a globalTokenTestAccounts) GlobalServiceAccountByID(_ context.Context, id uuid.UUID) (db.ServiceAccountRecord, error) {
	if a.account.ID != id {
		return db.ServiceAccountRecord{}, db.ErrServiceAccountNotFound
	}
	return a.account, nil
}

type globalTokenTestRepository struct {
	account    db.ServiceAccountRecord
	rows       map[uuid.UUID]db.APITokenRecord
	lastUsable bool
}

func (r *globalTokenTestRepository) CreateAPIToken(_ context.Context, value db.APITokenRecord) error {
	if r.rows == nil {
		r.rows = make(map[uuid.UUID]db.APITokenRecord)
	}
	if value.Grants == nil {
		value.Grants = []db.CredentialGrant{}
	}
	r.rows[value.ID] = value
	return nil
}

func (r *globalTokenTestRepository) APITokenByID(_ context.Context, id uuid.UUID) (db.APITokenRecord, error) {
	value, ok := r.rows[id]
	if !ok {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	return value, nil
}

func (r *globalTokenTestRepository) ServiceAccountTokenState(_ context.Context, accountID, tokenID uuid.UUID) (string, db.APITokenStatus, bool, error) {
	token, ok := r.rows[tokenID]
	if !ok || accountID != r.account.ID || token.ServiceAccountID != accountID {
		return "", "", false, db.ErrAPITokenNotFound
	}
	return r.account.Status, token.Status, r.lastUsable, nil
}

func (r *globalTokenTestRepository) ListAPITokensByServiceAccount(_ context.Context, accountID uuid.UUID) ([]db.APITokenRecord, error) {
	result := make([]db.APITokenRecord, 0, len(r.rows))
	for _, value := range r.rows {
		if value.ServiceAccountID == accountID {
			result = append(result, value)
		}
	}
	return result, nil
}

func (r *globalTokenTestRepository) SetAPITokenStatus(_ context.Context, target db.APITokenRecord, status db.APITokenStatus, now time.Time) (db.APITokenRecord, error) {
	value, ok := r.rows[target.ID]
	canUpdate := value.Status.Mutable()
	if status == db.APITokenActive && target.Status == db.APITokenProvisioning {
		canUpdate = value.Status == db.APITokenProvisioning
	}
	if !ok || value.UserID != target.UserID || value.ServiceAccountID != target.ServiceAccountID || status != db.APITokenRevoking && !canUpdate {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	value.Status = status
	if status == db.APITokenActive {
		value.DisabledAt = nil
	} else if value.DisabledAt == nil {
		value.DisabledAt = &now
	}
	r.rows[target.ID] = value
	return value, nil
}

func (r *globalTokenTestRepository) ReplaceAPITokenGrants(_ context.Context, id uuid.UUID, grants []db.CredentialGrant) (db.APITokenRecord, error) {
	value, ok := r.rows[id]
	if !ok || !value.Status.Mutable() {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	value.Grants = grants
	r.rows[id] = value
	return value, nil
}

func (r *globalTokenTestRepository) DeleteAPIToken(_ context.Context, id uuid.UUID) error {
	if _, ok := r.rows[id]; !ok {
		return db.ErrAPITokenNotFound
	}
	delete(r.rows, id)
	return nil
}

type globalTokenTestAuthorizer struct{ err error }

func (a globalTokenTestAuthorizer) RequireGlobalAdministrator(context.Context, authz.Principal) error {
	return a.err
}

type globalTokenTestLocker struct{ before func() }

func (l globalTokenTestLocker) Lock(ctx context.Context, operation func(context.Context) error) error {
	if l.before != nil {
		l.before()
	}
	return operation(ctx)
}

func TestTokenEnableRechecksAdministrationInsideLock(t *testing.T) {
	accountID, tokenID := uuid.New(), uuid.New()
	disabledAt := time.Now().UTC()
	accounts := globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: accountID, Status: "active"}}
	tokens := &globalTokenTestRepository{account: accounts.account, rows: map[uuid.UUID]db.APITokenRecord{
		tokenID: {ID: tokenID, ServiceAccountID: accountID, Status: db.APITokenDisabled, DisabledAt: &disabledAt},
	}}
	authorizer := &globalTokenTestAuthorizer{}
	locker := globalTokenTestLocker{before: func() { authorizer.err = authz.ErrForbidden }}
	service, err := NewGlobalService(accounts, tokens, authorizer, locker, globalTestRelationships{}, &fakeCredentialAuthority{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetTokenStatus(t.Context(), authz.User(uuid.New()), accountID, tokenID, true); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("token enable after access was revoked = %v, want forbidden", err)
	}
	if tokens.rows[tokenID].Status != db.APITokenDisabled {
		t.Fatal("disabled actor enabled a credential")
	}
}

func newGlobalTokenTestService(t *testing.T, accounts globalTokenTestAccounts, tokens *globalTokenTestRepository, authorizer globalTokenTestAuthorizer) *GlobalService {
	t.Helper()
	tokens.account = accounts.account
	service, err := NewGlobalService(accounts, tokens, authorizer, globalTokenTestLocker{}, globalTestRelationships{}, &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestGlobalTokenServiceCreatesListsAndChangesTokenStatus(t *testing.T) {
	accountID := uuid.New()
	accounts := globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: accountID, Name: "automation", Status: "active"}}
	tokens := &globalTokenTestRepository{rows: make(map[uuid.UUID]db.APITokenRecord)}
	service := newGlobalTokenTestService(t, accounts, tokens, globalTokenTestAuthorizer{})

	created, err := service.CreateToken(context.Background(), authz.User(uuid.New()), accountID, "ci")
	if err != nil {
		t.Fatal(err)
	}
	if created.Credential.AccessToken.IsZero() || created.Credential.ClientID == "" || created.Credential.ClientSecret.IsZero() {
		t.Fatal("Dex credential was not returned")
	}
	listed, err := service.ListTokens(context.Background(), authz.User(uuid.New()), accountID)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].ID != created.Metadata.ID || listed[0].ServiceAccountID != accountID || listed[0].Status != db.APITokenActive {
		t.Fatalf("listed tokens = %+v, want one metadata row", listed)
	}

	disabled, err := service.SetTokenStatus(context.Background(), authz.User(uuid.New()), accountID, created.Metadata.ID, false)
	if err != nil || disabled.DisabledAt == nil {
		t.Fatalf("SetStatus(disabled) = %+v, %v; want disabled token", disabled, err)
	}
	again, err := service.SetTokenStatus(context.Background(), authz.User(uuid.New()), accountID, created.Metadata.ID, true)
	if err != nil || again.DisabledAt != nil {
		t.Fatalf("SetStatus(enabled) = %+v, %v; want enabled token", again, err)
	}
}

type testCredentialAccessRetention struct {
	globalTestRelationships
	err   error
	check func(authz.Principal, bool)
}

func (r testCredentialAccessRetention) EnsureAdministrationRetainedAfterRemoval(_ context.Context, principal authz.Principal, eligible *bool) error {
	r.check(principal, eligible != nil && *eligible)
	return r.err
}

func TestGlobalTokenRemovalChecksTheLastUsableCredential(t *testing.T) {
	for _, operation := range []string{"disable", "delete"} {
		for _, scenario := range []struct {
			name            string
			lastUsable      bool
			alreadyDisabled bool
			wantErr         error
		}{
			{name: "last administrator credential", lastUsable: true, wantErr: authz.ErrLastGlobalAdmin},
			{name: "last environment owner credential", lastUsable: true, wantErr: authz.ErrLastOwner},
			{name: "another enabled credential"},
			{name: "already disabled credential", alreadyDisabled: true},
		} {
			t.Run(operation+"/"+scenario.name, func(t *testing.T) {
				accountID, tokenID := uuid.New(), uuid.New()
				account := globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: accountID, Status: "active"}}
				now := time.Now().UTC()
				token := db.APITokenRecord{ID: tokenID, ServiceAccountID: accountID, Status: db.APITokenActive}
				if scenario.alreadyDisabled {
					token.Status = db.APITokenDisabled
					token.DisabledAt = &now
				}
				tokens := &globalTokenTestRepository{
					account: account.account, rows: map[uuid.UUID]db.APITokenRecord{tokenID: token},
					lastUsable: scenario.lastUsable,
				}
				var underLock bool
				locker := globalTokenTestLocker{before: func() { underLock = true }}
				guard := testCredentialAccessRetention{err: scenario.wantErr, check: func(principal authz.Principal, knownUsable bool) {
					if !scenario.lastUsable || !knownUsable || !underLock || principal != authz.ServiceAccount(accountID) {
						t.Fatal("retention must check the target account under the mutation lock")
					}
				}}
				credential := uuid.NewString()
				authority := &fakeCredentialAuthority{tokens: map[string]uuid.UUID{credential: tokenID}}
				service, err := NewGlobalService(account, tokens, globalTokenTestAuthorizer{}, locker, guard, authority)
				if err != nil {
					t.Fatal(err)
				}
				actor := authz.ServiceAccount(accountID)
				if operation == "disable" {
					_, err = service.SetTokenStatus(t.Context(), actor, accountID, tokenID, false)
				} else {
					err = service.DeleteToken(t.Context(), actor, accountID, tokenID)
				}
				row, exists := tokens.rows[tokenID]
				if scenario.wantErr != nil {
					if !errors.Is(err, scenario.wantErr) || !exists || row.DisabledAt != nil || authority.tokens[credential] != tokenID {
						t.Fatalf("last credential changed: present=%t disabled=%t error=%v", exists, row.DisabledAt != nil, err)
					}
				} else if err != nil || (operation == "disable" && (!exists || row.DisabledAt == nil)) || (operation == "delete" && (exists || authority.tokens[credential] != uuid.Nil)) {
					t.Fatalf("%s did not complete: present=%t disabled=%t error=%v", operation, exists, row.DisabledAt != nil, err)
				}
			})
		}
	}
}

func TestGlobalTokenCreationRequiresAuthorityAndActiveAccount(t *testing.T) {
	accountID := uuid.New()
	accounts := globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: accountID, Name: "automation", Status: "active"}}
	tokens := &globalTokenTestRepository{rows: make(map[uuid.UUID]db.APITokenRecord)}
	service := newGlobalTokenTestService(t, accounts, tokens, globalTokenTestAuthorizer{err: authz.ErrForbidden})
	if _, err := service.CreateToken(context.Background(), authz.User(uuid.New()), accountID, "ci"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("Create() without permission error = %v, want forbidden", err)
	}

	disabledAccounts := globalTokenTestAccounts{account: accounts.account}
	disabledAccounts.account.Status = "disabled"
	service = newGlobalTokenTestService(t, disabledAccounts, tokens, globalTokenTestAuthorizer{})
	if _, err := service.CreateToken(context.Background(), authz.User(uuid.New()), accountID, "ci"); !errors.Is(err, ErrServiceAccountStatusConflict) {
		t.Fatalf("Create() with disabled account error = %v, want status conflict", err)
	}
}

func TestGlobalTokenServiceRejectsInvalidNamesBeforeIssuance(t *testing.T) {
	accountID := uuid.New()
	accounts := globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: accountID, Name: "automation", Status: "active"}}
	tokens := &globalTokenTestRepository{rows: make(map[uuid.UUID]db.APITokenRecord)}
	authority := &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}
	service, err := NewGlobalService(accounts, tokens, globalTokenTestAuthorizer{}, globalTokenTestLocker{}, globalTestRelationships{}, authority)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{" \t", "CLI\x00API"} {
		if _, err := service.CreateToken(t.Context(), authz.User(uuid.New()), accountID, name); !errors.Is(err, ErrInvalidAPIToken) {
			t.Fatalf("Create(%q) = %v, want invalid token input", name, err)
		}
	}
	if authority.createCalls != 0 || len(tokens.rows) != 0 {
		t.Fatal("invalid names reached credential issuance or metadata storage")
	}
}

func TestGlobalTokenCreationPreservesIssuerOutages(t *testing.T) {
	id := uuid.New()
	tokens := &globalTokenTestRepository{}
	unavailable := errors.New("credential issuer unavailable")
	service, err := NewGlobalService(globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: id, Status: "active"}}, tokens, globalTokenTestAuthorizer{}, globalTokenTestLocker{}, globalTestRelationships{}, &fakeCredentialAuthority{err: unavailable})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateToken(t.Context(), authz.User(uuid.New()), id, "automation"); !errors.Is(err, unavailable) {
		t.Fatalf("credential issuance failure = %v, want issuer outage", err)
	}
	if len(tokens.rows) != 1 {
		t.Fatal("failed issuance lost the reference needed for retry")
	}
	for _, token := range tokens.rows {
		if token.Status != db.APITokenProvisioning {
			t.Fatalf("failed issuance left a token in state %q", token.Status)
		}
	}
}

type interruptedIssuance struct {
	*fakeCredentialAuthority
	tokens  *globalTokenTestRepository
	t       *testing.T
	failure error
}

func (a interruptedIssuance) CreateMachineCredential(ctx context.Context, id uuid.UUID) (MachineCredential, error) {
	a.t.Helper()
	if a.tokens.rows[id].Status != db.APITokenProvisioning {
		a.t.Fatal("Dex was called without an inactive token reference")
	}
	if _, err := a.fakeCredentialAuthority.CreateMachineCredential(ctx, id); err != nil {
		a.t.Fatal(err)
	}
	return MachineCredential{}, a.failure
}

func TestInterruptedCredentialIssuanceKeepsAReferenceForDeletion(t *testing.T) {
	tokens := &globalTokenTestRepository{}
	native := &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}
	failure := errors.New("credential authority unavailable")
	authority := interruptedIssuance{fakeCredentialAuthority: native, tokens: tokens, t: t, failure: failure}
	_, err := issueCredential(t.Context(), tokens, authority, db.APITokenRecord{UserID: uuid.New(), Name: "cli"})
	if !errors.Is(err, failure) || len(tokens.rows) != 1 || len(native.tokens) != 1 {
		t.Fatalf("incomplete issuance lost its retry reference: %v", err)
	}
	for _, token := range tokens.rows {
		if token.Status != db.APITokenProvisioning {
			t.Fatalf("incomplete issuance left a token in state %q", token.Status)
		}
		if _, err := changeCredentialStatus(t.Context(), tokens, native, token, db.APITokenRevoking); err != nil {
			t.Fatal(err)
		}
	}
	if len(tokens.rows) != 0 || len(native.tokens) != 0 {
		t.Fatal("deletion retry left a token or native credential")
	}
}
