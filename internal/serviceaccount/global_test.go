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

type globalTestRelationships struct{}

func (globalTestRelationships) DeletePrincipalGrants(context.Context, authz.Principal) error {
	return nil
}

func (globalTestRelationships) EnsureAdministrationRetainedAfterRemoval(context.Context, authz.Principal) error {
	return nil
}

type globalDeletionAccounts struct {
	globalTokenTestAccounts
	deleted   bool
	tokens    *globalTokenTestRepository
	deleteErr error
}

func TestGlobalServiceRepeatedStatusPreservesAccountAndCredential(t *testing.T) {
	stamp := time.Unix(100, 0).UTC()
	for _, test := range []struct {
		status     string
		enabled    bool
		disabledAt *time.Time
	}{
		{status: "active", enabled: true},
		{status: "disabled", disabledAt: &stamp},
	} {
		t.Run(test.status, func(t *testing.T) {
			id, tokenID := uuid.New(), uuid.New()
			token := db.APITokenRecord{ID: tokenID, ServiceAccountID: id, DisabledAt: test.disabledAt}
			rows := &globalTokenTestRepository{rows: map[uuid.UUID]db.APITokenRecord{tokenID: token}}
			account := db.ServiceAccountRecord{ID: id, Status: test.status, UpdatedAt: stamp, DisabledAt: test.disabledAt}
			accounts := &globalDeletionAccounts{globalTokenTestAccounts: globalTokenTestAccounts{account: account}, tokens: rows}
			service, err := NewGlobalService(accounts, rows, globalTokenTestAuthorizer{}, globalTokenTestLocker{}, globalTestRelationships{}, &fakeCredentialAuthority{})
			if err != nil {
				t.Fatal(err)
			}
			updated, err := service.SetStatus(t.Context(), authz.User(uuid.NewString()), id, test.enabled)
			if err != nil {
				t.Fatal(err)
			}
			if accounts.account != account || updated.DisabledAt != account.DisabledAt || !updated.UpdatedAt.Equal(stamp) {
				t.Fatal("repeating the status transition changed the account")
			}
			if rows.rows[tokenID].DisabledAt != token.DisabledAt {
				t.Fatal("repeating the status transition changed the credential")
			}
		})
	}
}

func (r *globalDeletionAccounts) GlobalServiceAccountByID(ctx context.Context, id uuid.UUID) (db.ServiceAccountRecord, error) {
	if r.deleted {
		return db.ServiceAccountRecord{}, db.ErrServiceAccountNotFound
	}
	return r.globalTokenTestAccounts.GlobalServiceAccountByID(ctx, id)
}

func (r *globalDeletionAccounts) SetGlobalServiceAccountStatus(_ context.Context, id uuid.UUID, status string, disabledAt *time.Time) (db.ServiceAccountRecord, error) {
	if r.deleted || r.account.ID != id {
		return db.ServiceAccountRecord{}, db.ErrServiceAccountNotFound
	}
	r.account.Status, r.account.DisabledAt = status, disabledAt
	if status == "disabled" {
		for tokenID, token := range r.tokens.rows {
			if token.ServiceAccountID == id && token.Status == db.APITokenActive {
				token.Status = db.APITokenDisabled
				token.DisabledAt = disabledAt
				r.tokens.rows[tokenID] = token
			}
		}
	}
	return r.account, nil
}

func (r *globalDeletionAccounts) DeleteGlobalServiceAccount(_ context.Context, id uuid.UUID) error {
	if r.deleteErr != nil {
		return r.deleteErr
	}
	if r.deleted || r.account.ID != id {
		return db.ErrServiceAccountNotFound
	}
	r.deleted = true
	for tokenID, token := range r.tokens.rows {
		if token.ServiceAccountID == id {
			delete(r.tokens.rows, tokenID)
		}
	}
	return nil
}

func TestGlobalServiceDeletionRetainsCredentialReferencesUntilRevocationSucceeds(t *testing.T) {
	id, tokenID := uuid.New(), uuid.New()
	tokens := &globalTokenTestRepository{rows: map[uuid.UUID]db.APITokenRecord{tokenID: {ID: tokenID, ServiceAccountID: id}}}
	accounts := globalDeletionAccounts{globalTokenTestAccounts: globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: id, Name: "automation", Status: "active"}}, tokens: tokens}
	unavailable := errors.New("issuer unavailable")
	authority := &fakeCredentialAuthority{tokens: map[string]uuid.UUID{"issued": tokenID}, err: unavailable}
	service, err := NewGlobalService(&accounts, tokens, globalTokenTestAuthorizer{}, globalTokenTestLocker{}, globalTestRelationships{}, authority)
	if err != nil {
		t.Fatal(err)
	}
	actor := authz.User(uuid.NewString())
	if err := service.Delete(t.Context(), actor, id); !errors.Is(err, unavailable) {
		t.Fatalf("failed deletion = %v, want issuer error", err)
	}
	if token, exists := tokens.rows[tokenID]; accounts.deleted || accounts.account.Status != db.IdentityStatusDeleting || !exists || token.DisabledAt != nil {
		t.Fatal("failed revocation lost deletion intent or changed credential metadata")
	}
	authority.err = nil
	accounts.deleteErr = errors.New("account storage unavailable")
	if err := service.Delete(t.Context(), actor, id); !errors.Is(err, accounts.deleteErr) {
		t.Fatalf("failed final deletion = %v, want database error", err)
	}
	if token, exists := tokens.rows[tokenID]; accounts.deleted || accounts.account.Status != db.IdentityStatusDeleting || !exists || token.DisabledAt != nil || len(authority.tokens) != 0 {
		t.Fatal("database failure lost retryable cleanup state or retained a Dex credential")
	}
	accounts.deleteErr = nil
	if err := service.Delete(t.Context(), actor, id); err != nil {
		t.Fatalf("retry deletion: %v", err)
	}
	if !accounts.deleted || len(tokens.rows) != 0 || len(authority.tokens) != 0 {
		t.Fatal("successful retry retained the account, token references or issuer credential")
	}
}

type globalOwnerRelationships struct {
	globalTestRelationships
}

func (globalOwnerRelationships) EnsureAdministrationRetainedAfterRemoval(context.Context, authz.Principal) error {
	return authz.ErrLastOwner
}

func TestGlobalServiceCannotDisableLastEnvironmentOwner(t *testing.T) {
	id := uuid.New()
	tokens := &globalTokenTestRepository{}
	accounts := globalDeletionAccounts{globalTokenTestAccounts: globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: id, Name: "automation", Status: "active"}}, tokens: tokens}
	service, err := NewGlobalService(&accounts, tokens, globalTokenTestAuthorizer{}, globalTokenTestLocker{}, globalOwnerRelationships{}, &fakeCredentialAuthority{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetStatus(t.Context(), authz.User(uuid.NewString()), id, false); !errors.Is(err, authz.ErrLastOwner) {
		t.Fatalf("disable sole environment owner = %v, want last owner error", err)
	}
	if accounts.account.Status != "active" {
		t.Fatal("rejected disable changed the owner's status")
	}
}

func TestGlobalAccountChangesRejectActorsDisabledBeforeMutationLock(t *testing.T) {
	for _, actor := range []authz.Principal{authz.User(uuid.NewString()), authz.ServiceAccount(uuid.NewString())} {
		t.Run(string(actor.Kind), func(t *testing.T) {
			id := uuid.New()
			tokens := &globalTokenTestRepository{}
			accounts := &globalDeletionAccounts{globalTokenTestAccounts: globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: id, Status: "disabled"}}, tokens: tokens}
			activity := &globalTokenTestStatus{enabled: true}
			locker := globalTokenTestLocker{before: func() { activity.enabled = false }}
			authorizer, err := authz.NewRequestAuthorizer(globalTokenTestAuthorizer{}, activity, unavailableTestCredential, nil)
			if err != nil {
				t.Fatal(err)
			}
			service, err := NewGlobalService(accounts, tokens, authorizer, locker, globalTestRelationships{}, &fakeCredentialAuthority{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.SetStatus(t.Context(), actor, id, true); !errors.Is(err, authz.ErrForbidden) {
				t.Fatalf("account enable after actor disable = %v, want forbidden", err)
			}
			if accounts.account.Status != "disabled" {
				t.Fatal("disabled actor enabled a service account")
			}
		})
	}
}

type globalFailingDeletionRelationships struct {
	globalTestRelationships
	fail bool
}

func (r *globalFailingDeletionRelationships) DeletePrincipalGrants(context.Context, authz.Principal) error {
	if r.fail {
		return authz.ErrAuthorizationStore
	}
	return nil
}

func TestGlobalServiceDeletionCannotBeEnabledAndRetriesAfterRelationshipFailure(t *testing.T) {
	id, tokenID := uuid.New(), uuid.New()
	tokens := &globalTokenTestRepository{rows: map[uuid.UUID]db.APITokenRecord{tokenID: {ID: tokenID, ServiceAccountID: id}}}
	accounts := globalDeletionAccounts{globalTokenTestAccounts: globalTokenTestAccounts{account: db.ServiceAccountRecord{ID: id, Name: "automation", Status: "active"}}, tokens: tokens}
	relationships := &globalFailingDeletionRelationships{fail: true}
	authority := &fakeCredentialAuthority{tokens: map[string]uuid.UUID{"issued": tokenID}}
	service, err := NewGlobalService(&accounts, tokens, globalTokenTestAuthorizer{}, globalTokenTestLocker{}, relationships, authority)
	if err != nil {
		t.Fatal(err)
	}
	actor := authz.User(uuid.NewString())
	if err := service.Delete(t.Context(), actor, id); !errors.Is(err, authz.ErrAuthorizationStore) {
		t.Fatalf("deletion error = %v, want authorization store failure", err)
	}
	if accounts.deleted || accounts.account.Status != db.IdentityStatusDeleting || len(tokens.rows) != 1 || len(authority.tokens) != 1 {
		t.Fatal("failed relationship cleanup lost references or re-enabled the account")
	}
	for _, enabled := range []bool{true, false} {
		if _, err := service.SetStatus(t.Context(), actor, id, enabled); !errors.Is(err, ErrServiceAccountStatusConflict) {
			t.Fatalf("changing status during deletion = %v, want conflict", err)
		}
	}
	name := "Another name"
	if _, err := service.Update(t.Context(), actor, id, &name, nil); !errors.Is(err, ErrServiceAccountStatusConflict) {
		t.Fatalf("updating profile during deletion = %v, want conflict", err)
	}
	relationships.fail = false
	if err := service.Delete(t.Context(), actor, id); err != nil {
		t.Fatal(err)
	}
	if !accounts.deleted || len(tokens.rows) != 0 || len(authority.tokens) != 0 {
		t.Fatal("retry did not complete deletion after relationship cleanup failure")
	}
}

func (globalDeletionAccounts) CreateGlobalServiceAccount(context.Context, db.ServiceAccountRecord) (db.ServiceAccountRecord, error) {
	return db.ServiceAccountRecord{}, db.ErrServiceAccountNotFound
}

func (globalDeletionAccounts) ListGlobalServiceAccounts(context.Context, string, int, int) ([]db.ServiceAccountRecord, int64, error) {
	return nil, 0, nil
}

func (globalDeletionAccounts) UpdateGlobalServiceAccount(context.Context, db.ServiceAccountRecord) (db.ServiceAccountRecord, error) {
	return db.ServiceAccountRecord{}, db.ErrServiceAccountNotFound
}

type accountTextRepository struct {
	GlobalRepository
	account db.ServiceAccountRecord
	writes  int
	reads   int
}

func (r *accountTextRepository) CreateGlobalServiceAccount(_ context.Context, account db.ServiceAccountRecord) (db.ServiceAccountRecord, error) {
	r.writes++
	r.account = account
	return account, nil
}

func (r *accountTextRepository) GlobalServiceAccountByID(context.Context, uuid.UUID) (db.ServiceAccountRecord, error) {
	return r.account, nil
}

func (r *accountTextRepository) UpdateGlobalServiceAccount(_ context.Context, account db.ServiceAccountRecord) (db.ServiceAccountRecord, error) {
	r.writes++
	r.account = account
	return account, nil
}

func (r *accountTextRepository) ListGlobalServiceAccounts(context.Context, string, int, int) ([]db.ServiceAccountRecord, int64, error) {
	r.reads++
	return nil, 0, nil
}

func TestServiceAccountTextRejectsInvalidInput(t *testing.T) {
	for _, input := range []struct{ operation, text string }{
		{"create name", "Automation\x00DNS"},
		{"create description", "Automation\x00DNS"},
		{"update name", "Automation\x00DNS"},
		{"update description", "Automation\x00DNS"},
		{"search NUL", "Automation\x00DNS"},
		{"search invalid UTF-8", "Automation\xffDNS"},
	} {
		t.Run(input.operation, func(t *testing.T) {
			id := uuid.New()
			repository := &accountTextRepository{account: db.ServiceAccountRecord{ID: id, Name: "Automation", Status: "active"}}
			service := &GlobalService{repository: repository, authorizer: globalTokenTestAuthorizer{}, locker: globalTokenTestLocker{}}
			actor, text := authz.User("administrator"), input.text
			var err error
			switch input.operation {
			case "create name":
				_, err = service.Create(t.Context(), actor, text, "")
			case "create description":
				_, err = service.Create(t.Context(), actor, "Automation", text)
			case "update name":
				_, err = service.Update(t.Context(), actor, id, &text, nil)
			case "update description":
				_, err = service.Update(t.Context(), actor, id, nil, &text)
			case "search NUL", "search invalid UTF-8":
				_, err = service.List(t.Context(), actor, text, 50, 0)
			}
			if !errors.Is(err, ErrInvalidGlobalServiceAccount) {
				t.Fatalf("%s = %v, want invalid service-account input", input.operation, err)
			}
			if repository.writes != 0 || repository.reads != 0 {
				t.Fatal("invalid text changed or searched the service-account directory")
			}
		})
	}
}

func TestServiceAccountTextPreservesUnicodeAndEmptyDescriptions(t *testing.T) {
	for _, description := range []string{"", "  Línea uno\nLínea dos\t界  "} {
		repository := &accountTextRepository{}
		service := &GlobalService{repository: repository, authorizer: globalTokenTestAuthorizer{}, locker: globalTokenTestLocker{}}
		account, err := service.Create(t.Context(), authz.User("administrator"), "  Operación\t界  ", description)
		if err != nil || account.Name != "Operación\t界" {
			t.Fatalf("create Unicode name = %q, %v", account.Name, err)
		}
		want := ""
		if description != "" {
			want = "Línea uno\nLínea dos\t界"
		}
		if account.Description != want {
			t.Fatalf("description = %q, want %q", account.Description, want)
		}
	}
}
