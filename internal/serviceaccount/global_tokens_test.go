package serviceaccount

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type globalTokenTestAccounts struct {
	account db.ServiceAccountRecord
}

func unavailableTestCredential(context.Context, uuid.UUID) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, authz.ErrAuthorizationStore
}

func (a globalTokenTestAccounts) GlobalServiceAccountByID(_ context.Context, id uuid.UUID) (db.ServiceAccountRecord, error) {
	if a.account.ID != id {
		return db.ServiceAccountRecord{}, db.ErrServiceAccountNotFound
	}
	return a.account, nil
}

type globalTokenTestRepository struct {
	account db.ServiceAccountRecord
	rows    map[uuid.UUID]db.APITokenRecord
}

func (r *globalTokenTestRepository) CreateAPIToken(_ context.Context, value db.APITokenRecord) (db.APITokenRecord, error) {
	if r.rows == nil {
		r.rows = make(map[uuid.UUID]db.APITokenRecord)
	}
	r.rows[value.ID] = value
	return value, nil
}

func (r *globalTokenTestRepository) PublishAPIToken(_ context.Context, id uuid.UUID) (db.APITokenRecord, error) {
	value, ok := r.rows[id]
	if !ok || value.Status != db.APITokenProvisioning {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	value.Status = db.APITokenActive
	r.rows[id] = value
	return value, nil
}

func (r *globalTokenTestRepository) APITokenByID(_ context.Context, id uuid.UUID) (db.APITokenRecord, error) {
	value, ok := r.rows[id]
	if !ok {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	return value, nil
}

func (r *globalTokenTestRepository) ServiceAccountTokenState(_ context.Context, accountID, tokenID uuid.UUID) (string, db.APITokenStatus, error) {
	token, ok := r.rows[tokenID]
	if !ok || accountID != r.account.ID || token.ServiceAccountID != accountID {
		return "", "", db.ErrAPITokenNotFound
	}
	return r.account.Status, token.Status, nil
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

func (r *globalTokenTestRepository) ServiceAccountHasUsableCredential(_ context.Context, accountID, excludedID uuid.UUID) (bool, error) {
	for _, value := range r.rows {
		if value.ServiceAccountID == accountID && value.ID != excludedID && value.Status == db.APITokenActive {
			return true, nil
		}
	}
	return false, nil
}

func (r *globalTokenTestRepository) DisableAPIToken(_ context.Context, id uuid.UUID, now time.Time) (db.APITokenRecord, error) {
	value, ok := r.rows[id]
	if !ok || !value.Status.Mutable() {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	if value.DisabledAt == nil {
		value.DisabledAt = &now
	}
	value.Status = db.APITokenDisabled
	r.rows[id] = value
	return value, nil
}

func (r *globalTokenTestRepository) EnableAPIToken(_ context.Context, id uuid.UUID) (db.APITokenRecord, error) {
	value, ok := r.rows[id]
	if !ok || !value.Status.Mutable() {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	value.Status = db.APITokenActive
	value.DisabledAt = nil
	r.rows[id] = value
	return value, nil
}

func (r *globalTokenTestRepository) BeginAPITokenRevocation(_ context.Context, id uuid.UUID, now time.Time) error {
	value, ok := r.rows[id]
	if !ok {
		return db.ErrAPITokenNotFound
	}
	value.Status = db.APITokenRevoking
	if value.DisabledAt == nil {
		value.DisabledAt = &now
	}
	r.rows[id] = value
	return nil
}

func (r *globalTokenTestRepository) ReplaceAPITokenGrants(_ context.Context, id uuid.UUID, grants json.RawMessage) (db.APITokenRecord, error) {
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

func (a globalTokenTestAuthorizer) Check(context.Context, authz.Principal, authz.Relation, authz.Resource) (bool, error) {
	return a.err == nil, a.err
}

func (a globalTokenTestAuthorizer) CheckZone(context.Context, authz.Principal, authz.Relation, string, authz.ZoneTarget) (bool, error) {
	return a.err == nil, a.err
}

type globalTokenTestStatus struct{ enabled bool }

func (s globalTokenTestStatus) PrincipalEnabled(context.Context, authz.Principal) (bool, error) {
	return s.enabled, nil
}

type globalTokenTestLocker struct{ before func() }

func (l globalTokenTestLocker) Lock(ctx context.Context, operation func(context.Context) error) error {
	if l.before != nil {
		l.before()
	}
	return operation(ctx)
}

func TestGlobalTokenChangesRejectActorsDisabledBeforeMutationLock(t *testing.T) {
	for _, actor := range []authz.Principal{authz.User(uuid.NewString()), authz.ServiceAccount(uuid.NewString())} {
		t.Run(string(actor.Kind), func(t *testing.T) {
			accountID, tokenID := uuid.New(), uuid.New()
			disabledAt := time.Now().UTC()
			tokens := &globalTokenTestRepository{rows: map[uuid.UUID]db.APITokenRecord{tokenID: {ID: tokenID, ServiceAccountID: accountID, Status: db.APITokenDisabled, DisabledAt: &disabledAt}}}
			activity := &globalTokenTestStatus{enabled: true}
			locker := globalTokenTestLocker{before: func() { activity.enabled = false }}
			authorizer, err := authz.NewRequestAuthorizer(globalTokenTestAuthorizer{}, activity, unavailableTestCredential, nil)
			if err != nil {
				t.Fatal(err)
			}
			service, err := NewGlobalTokenService(globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: accountID, Status: "active"}}, tokens, authorizer, locker, &fakeCredentialAuthority{}, globalTestRelationships{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.SetStatus(t.Context(), actor, accountID, tokenID, true); !errors.Is(err, authz.ErrForbidden) {
				t.Fatalf("token enable after actor disable = %v, want forbidden", err)
			}
			if tokens.rows[tokenID].DisabledAt == nil {
				t.Fatal("disabled actor enabled a credential")
			}
		})
	}
}

func newGlobalTokenTestService(t *testing.T, accounts globalTokenTestAccounts, tokens *globalTokenTestRepository, authorizer globalTokenTestAuthorizer, status globalTokenTestStatus) *GlobalTokenService {
	t.Helper()
	tokens.account = accounts.account
	requestAuthorizer, err := authz.NewRequestAuthorizer(authorizer, &status, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewGlobalTokenService(accounts, tokens, requestAuthorizer, globalTokenTestLocker{}, &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}, globalTestRelationships{})
	if err != nil {
		t.Fatalf("NewGlobalTokenService() error = %v", err)
	}
	return service
}

func TestGlobalTokenServiceCreatesListsAndChangesTokenStatus(t *testing.T) {
	accountID := uuid.New()
	accounts := globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: accountID, Name: "automation", Status: "active"}}
	tokens := &globalTokenTestRepository{rows: make(map[uuid.UUID]db.APITokenRecord)}
	service := newGlobalTokenTestService(t, accounts, tokens, globalTokenTestAuthorizer{}, globalTokenTestStatus{enabled: true})

	created, err := service.Create(context.Background(), authz.User(uuid.NewString()), accountID, "ci")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if created.Credential.AccessToken.IsZero() || created.Credential.ClientID == "" || created.Credential.ClientSecret.IsZero() {
		t.Fatal("Dex credential was not returned")
	}
	if tokens.rows[created.Metadata.ID].ID != created.Metadata.ID {
		t.Fatal("credential reference was not stored")
	}

	listed, err := service.List(context.Background(), authz.User(uuid.NewString()), accountID)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(listed) != 1 || listed[0].ID != created.Metadata.ID {
		t.Fatalf("listed tokens = %+v, want one metadata row", listed)
	}

	disabled, err := service.SetStatus(context.Background(), authz.User(uuid.NewString()), accountID, created.Metadata.ID, false)
	if err != nil || disabled.DisabledAt == nil {
		t.Fatalf("SetStatus(disabled) = %+v, %v; want disabled token", disabled, err)
	}
	again, err := service.SetStatus(context.Background(), authz.User(uuid.NewString()), accountID, created.Metadata.ID, true)
	if err != nil || again.DisabledAt != nil {
		t.Fatalf("SetStatus(enabled) = %+v, %v; want enabled token", again, err)
	}
}

type testCredentialAccessRetention struct {
	err   error
	check func(authz.Principal)
}

func (r testCredentialAccessRetention) EnsureAdministrationRetainedAfterRemoval(_ context.Context, principal authz.Principal) error {
	r.check(principal)
	return r.err
}

func TestGlobalTokenRemovalRetainsLastAdministratorAndOwner(t *testing.T) {
	for _, operation := range []string{"disable", "delete"} {
		for _, scenario := range []struct {
			name            string
			otherEnabled    bool
			alreadyDisabled bool
			wantErr         error
		}{
			{name: "last administrator credential", wantErr: authz.ErrLastGlobalAdmin},
			{name: "last environment owner credential", wantErr: authz.ErrLastOwner},
			{name: "another enabled credential", otherEnabled: true},
			{name: "already disabled credential", alreadyDisabled: true},
		} {
			t.Run(operation+"/"+scenario.name, func(t *testing.T) {
				accountID, tokenID, alternativeID := uuid.New(), uuid.New(), uuid.New()
				account := globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: accountID, Status: "active"}}
				now := time.Now().UTC()
				token := db.APITokenRecord{ID: tokenID, ServiceAccountID: accountID, Status: db.APITokenActive}
				if scenario.alreadyDisabled {
					token.Status = db.APITokenDisabled
					token.DisabledAt = &now
				}
				alternative := db.APITokenRecord{ID: alternativeID, ServiceAccountID: accountID, Status: db.APITokenDisabled, DisabledAt: &now}
				if scenario.otherEnabled {
					alternative.Status = db.APITokenActive
					alternative.DisabledAt = nil
				}
				tokens := &globalTokenTestRepository{account: account.account, rows: map[uuid.UUID]db.APITokenRecord{tokenID: token, alternativeID: alternative}}
				var underLock bool
				locker := globalTokenTestLocker{before: func() { underLock = true }}
				guard := testCredentialAccessRetention{err: scenario.wantErr, check: func(principal authz.Principal) {
					if !underLock || principal != authz.ServiceAccount(accountID.String()) {
						t.Fatal("retention must check the target account under the mutation lock")
					}
				}}
				credential := uuid.NewString()
				authority := &fakeCredentialAuthority{tokens: map[string]uuid.UUID{credential: tokenID}}
				service, err := NewGlobalTokenService(account, tokens, globalTokenTestAuthorizer{}, locker, authority, guard)
				if err != nil {
					t.Fatal(err)
				}
				actor := authz.ServiceAccount(accountID.String())
				if operation == "disable" {
					_, err = service.SetStatus(t.Context(), actor, accountID, tokenID, false)
				} else {
					err = service.Delete(t.Context(), actor, accountID, tokenID)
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

func TestGlobalTokenServiceRejectsDisabledActorsAndAccounts(t *testing.T) {
	accountID := uuid.New()
	accounts := globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: accountID, Name: "automation", Status: "active"}}
	tokens := &globalTokenTestRepository{rows: make(map[uuid.UUID]db.APITokenRecord)}
	service := newGlobalTokenTestService(t, accounts, tokens, globalTokenTestAuthorizer{}, globalTokenTestStatus{enabled: false})
	if _, err := service.Create(context.Background(), authz.User(uuid.NewString()), accountID, "ci"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("Create() with disabled actor error = %v, want forbidden", err)
	}

	disabledAccounts := globalTokenTestAccounts{account: accounts.account}
	disabledAccounts.account.Status = "disabled"
	service = newGlobalTokenTestService(t, disabledAccounts, tokens, globalTokenTestAuthorizer{}, globalTokenTestStatus{enabled: true})
	if _, err := service.Create(context.Background(), authz.User(uuid.NewString()), accountID, "ci"); !errors.Is(err, ErrServiceAccountStatusConflict) {
		t.Fatalf("Create() with disabled account error = %v, want status conflict", err)
	}
}

func TestGlobalTokenServiceRejectsBlankTokenNames(t *testing.T) {
	accountID := uuid.New()
	accounts := globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: accountID, Name: "automation", Status: "active"}}
	tokens := &globalTokenTestRepository{rows: make(map[uuid.UUID]db.APITokenRecord)}
	service := newGlobalTokenTestService(t, accounts, tokens, globalTokenTestAuthorizer{}, globalTokenTestStatus{enabled: true})
	for _, name := range []string{"", "   ", "\t\n"} {
		if _, err := service.Create(t.Context(), authz.User(uuid.NewString()), accountID, name); !errors.Is(err, ErrInvalidAPIToken) {
			t.Fatalf("Create(%q) = %v, want invalid token input", name, err)
		}
	}
	if len(tokens.rows) != 0 {
		t.Fatal("invalid names created credentials")
	}
}

func TestGlobalTokenCreationPreservesIssuerOutages(t *testing.T) {
	id := uuid.New()
	tokens := &globalTokenTestRepository{}
	unavailable := errors.New("credential issuer unavailable")
	service, err := NewGlobalTokenService(globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: id, Status: "active"}}, tokens, globalTokenTestAuthorizer{}, globalTokenTestLocker{}, &fakeCredentialAuthority{err: unavailable}, globalTestRelationships{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(t.Context(), authz.User(uuid.NewString()), id, "automation"); !errors.Is(err, unavailable) {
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

func TestGlobalCredentialsHaveNoLifetimeCountCeiling(t *testing.T) {
	id := uuid.New()
	tokens := &globalTokenTestRepository{rows: make(map[uuid.UUID]db.APITokenRecord)}
	for range 1000 {
		tokenID := uuid.New()
		tokens.rows[tokenID] = db.APITokenRecord{ID: tokenID, ServiceAccountID: id}
	}
	service := newGlobalTokenTestService(t, globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: id, Status: "active"}}, tokens, globalTokenTestAuthorizer{}, globalTokenTestStatus{enabled: true})
	actor := authz.User(uuid.NewString())
	if _, err := service.Create(t.Context(), actor, id, "next credential"); err != nil {
		t.Fatal(err)
	}
	listed, err := service.List(t.Context(), actor, id)
	if err != nil || len(listed) != 1001 {
		t.Fatalf("complete token list = %d, %v, want 1001", len(listed), err)
	}
}

func TestTokenNamesRejectNULBeforeIssuance(t *testing.T) {
	for _, kind := range []string{"service account", "personal"} {
		t.Run(kind, func(t *testing.T) {
			id := uuid.New()
			tokens := &globalTokenTestRepository{}
			authority := &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}
			var err error
			if kind == "personal" {
				service, setupErr := NewPersonalTokenService(tokens, personalUsers{id: {ID: id, Status: "active"}}, &personalRelationships{}, authority, globalTokenTestLocker{})
				if setupErr != nil {
					t.Fatal(setupErr)
				}
				_, err = service.Create(t.Context(), authz.User(id.String()), "CLI\x00DNS", nil)
			} else {
				service, setupErr := NewGlobalTokenService(globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: id, Status: "active"}}, tokens, globalTokenTestAuthorizer{}, globalTokenTestLocker{}, authority, globalTestRelationships{})
				if setupErr != nil {
					t.Fatal(setupErr)
				}
				_, err = service.Create(t.Context(), authz.User("administrator"), id, "CLI\x00DNS")
			}
			if !errors.Is(err, ErrInvalidAPIToken) {
				t.Fatalf("token name with NUL = %v, want invalid token input", err)
			}
			if authority.createCalls != 0 || len(tokens.rows) != 0 {
				t.Fatal("invalid token name reached credential issuance or metadata storage")
			}
		})
	}
}

func (a globalTokenTestAuthorizer) EffectiveZoneRole(context.Context, authz.Principal, string, authz.ZoneTarget) (authz.Relation, error) {
	return "", nil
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
	_, _, err := issueCredential(t.Context(), tokens, authority, db.APITokenRecord{UserID: uuid.New(), Name: "cli"})
	if !errors.Is(err, failure) || len(tokens.rows) != 1 || len(native.tokens) != 1 {
		t.Fatalf("incomplete issuance lost its retry reference: %v", err)
	}
	for id, token := range tokens.rows {
		if token.Status != db.APITokenProvisioning {
			t.Fatalf("incomplete issuance left a token in state %q", token.Status)
		}
		if err := deleteCredential(t.Context(), tokens, native, id, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if len(tokens.rows) != 0 || len(native.tokens) != 0 {
		t.Fatal("deletion retry left a token or native credential")
	}
}
