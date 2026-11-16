package serviceaccount

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

func (r *globalTokenTestRepository) ListAPITokensByUser(_ context.Context, id uuid.UUID) ([]db.APITokenRecord, error) {
	result := []db.APITokenRecord{}
	for _, row := range r.rows {
		if row.UserID == id {
			result = append(result, row)
		}
	}
	return result, nil
}

type personalUsers map[uuid.UUID]db.UserRecord

func (u personalUsers) UserByID(_ context.Context, id uuid.UUID) (db.UserRecord, error) {
	user, ok := u[id]
	if !ok {
		return db.UserRecord{}, db.ErrUserNotFound
	}
	return user, nil
}

type personalRelationships struct {
	deny          bool
	validationErr error
}

func (r *personalRelationships) ValidateCredentialGrants(context.Context, uuid.UUID, []authz.CredentialGrant) error {
	if r.deny {
		return authz.ErrForbidden
	}
	return r.validationErr
}

func TestPersonalTokenGrantValidationLeavesExistingCredentialsUnchanged(t *testing.T) {
	owner := uuid.New()
	tokens := &globalTokenTestRepository{}
	authority := &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}
	relationships := &personalRelationships{}
	service, err := NewPersonalTokenService(tokens, personalUsers{owner: {ID: owner, Status: "active"}}, relationships, authority, globalTokenTestLocker{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, actor := t.Context(), authz.User(owner.String())
	grants := []authz.CredentialGrant{{EnvironmentID: uuid.NewString(), Role: authz.RelationViewer}}
	issued, err := service.Create(ctx, actor, "cli", grants)
	if err != nil {
		t.Fatal(err)
	}
	relationships.validationErr = authz.ErrInvalidCredentialGrant
	replacement := []authz.CredentialGrant{{EnvironmentID: uuid.NewString(), Role: authz.RelationOperator}}
	if _, err := service.Create(ctx, actor, "rejected", replacement); !errors.Is(err, ErrInvalidAPIToken) {
		t.Fatalf("invalid issuance error = %v", err)
	}
	if _, err := service.ReplaceGrants(ctx, actor, issued.Record.ID, replacement); !errors.Is(err, ErrInvalidAPIToken) {
		t.Fatalf("invalid replacement error = %v", err)
	}
	saved, err := authz.DecodeCredentialGrants(tokens.rows[issued.Record.ID].Grants)
	if err != nil || !slices.Equal(saved, grants) || authority.createCalls != 1 {
		t.Fatalf("rejected changes affected credentials or permissions: %v, %v", saved, err)
	}
}

type personalCreateFailure struct {
	*globalTokenTestRepository
	err error
}

func (r personalCreateFailure) CreateAPIToken(context.Context, db.APITokenRecord) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, r.err
}

func TestPersonalCredentialRevocation(t *testing.T) {
	for _, deleteUser := range []bool{false, true} {
		t.Run(map[bool]string{false: "token", true: "user"}[deleteUser], func(t *testing.T) {
			id := uuid.New()
			actor := authz.User(id.String())
			tokens := &globalTokenTestRepository{}
			authority := &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}
			relationships := &personalRelationships{}
			service, err := NewPersonalTokenService(tokens, personalUsers{id: {ID: id, Status: "active"}}, relationships, authority, globalTokenTestLocker{})
			if err != nil {
				t.Fatal(err)
			}
			created, err := service.Create(t.Context(), actor, "cli", nil)
			if err != nil {
				t.Fatal(err)
			}
			if deleteUser {
				err = RevokeOwnerCredentials(t.Context(), authority, []db.APITokenRecord{created.Record})
			} else {
				err = service.Delete(t.Context(), actor, created.Record.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(authority.tokens) != 0 {
				t.Fatal("issuer credential still active")
			}
			_, retained := tokens.rows[created.Record.ID]
			if retained != deleteUser {
				t.Fatalf("credential reference retained = %t, want %t", retained, deleteUser)
			}
		})
	}
}

func TestFailedPersonalCredentialReservationDoesNotCallDex(t *testing.T) {
	id := uuid.New()
	original := errors.New("token storage failed")
	tokens := personalCreateFailure{globalTokenTestRepository: &globalTokenTestRepository{}, err: original}
	authority := &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}
	relationships := &personalRelationships{}
	service, err := NewPersonalTokenService(tokens, personalUsers{id: {ID: id, Status: "active"}}, relationships, authority, globalTokenTestLocker{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(t.Context(), authz.User(id.String()), "cli", []authz.CredentialGrant{{EnvironmentID: uuid.NewString(), Role: authz.RelationViewer}}); !errors.Is(err, original) {
		t.Fatalf("failed creation = %v, want original storage error", err)
	}
	if authority.createCalls != 0 {
		t.Fatalf("failed reservation called Dex: %d", authority.createCalls)
	}
}

func TestPersonalCredentialsHaveNoLifetimeCountCeiling(t *testing.T) {
	id := uuid.New()
	tokens := &globalTokenTestRepository{rows: make(map[uuid.UUID]db.APITokenRecord)}
	for range 1000 {
		tokenID := uuid.New()
		tokens.rows[tokenID] = db.APITokenRecord{ID: tokenID, UserID: id, Grants: []byte(`[]`)}
	}
	service, err := NewPersonalTokenService(tokens, personalUsers{id: {ID: id, Status: "active"}}, &personalRelationships{}, &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}, globalTokenTestLocker{})
	if err != nil {
		t.Fatal(err)
	}
	actor := authz.User(id.String())
	if _, err := service.Create(t.Context(), actor, "next credential", nil); err != nil {
		t.Fatal(err)
	}
	listed, err := service.List(t.Context(), actor)
	if err != nil || len(listed) != 1001 {
		t.Fatalf("complete token list = %d, %v, want 1001", len(listed), err)
	}
}

func TestPersonalCredentialLifecycleUsesAuthorityAndBindsOwner(t *testing.T) {
	ctx := t.Context()
	id := uuid.New()
	actor := authz.User(id.String())
	users := personalUsers{id: {ID: id, Status: "active"}}
	tokens := &globalTokenTestRepository{}
	authority := &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}
	relationships := &personalRelationships{}
	service, err := NewPersonalTokenService(tokens, users, relationships, authority, globalTokenTestLocker{})
	if err != nil {
		t.Fatal(err)
	}
	grant := authz.CredentialGrant{EnvironmentID: uuid.NewString(), Role: authz.RelationViewer}
	relationships.deny = true
	if _, err := service.Create(ctx, actor, "cli", []authz.CredentialGrant{grant}); !errors.Is(err, authz.ErrForbidden) || len(authority.tokens) != 0 {
		t.Fatal("ceiling above current owner access issued a credential")
	}
	relationships.deny = false
	created, err := service.Create(ctx, actor, "cli", []authz.CredentialGrant{grant})
	if err != nil || created.Record.UserID != id || created.Record.ServiceAccountID != uuid.Nil {
		t.Fatalf("personal creation ownership: %v", err)
	}
	replacement := authz.CredentialGrant{EnvironmentID: grant.EnvironmentID, Role: authz.RelationOperator}
	updated, err := service.ReplaceGrants(ctx, actor, created.Record.ID, []authz.CredentialGrant{replacement})
	if err != nil || updated.Record.ID != created.Record.ID || len(updated.Grants) != 1 || updated.Grants[0] != replacement {
		t.Fatalf("personal credential grant replacement: %+v, %v", updated, err)
	}
	if got, err := authz.DecodeCredentialGrants(tokens.rows[created.Record.ID].Grants); err != nil || len(got) != 1 || got[0] != replacement {
		t.Fatalf("personal credential relationship replacement: %+v", got)
	}
	disabled, err := service.SetStatus(ctx, actor, created.Record.ID, false)
	if err != nil || disabled.Record.DisabledAt == nil {
		t.Fatalf("personal credential disable: %+v, %v", disabled, err)
	}
	disabledGrant := authz.CredentialGrant{EnvironmentID: grant.EnvironmentID, Role: authz.RelationViewer}
	updated, err = service.ReplaceGrants(ctx, actor, created.Record.ID, []authz.CredentialGrant{disabledGrant})
	if err != nil || len(updated.Grants) != 1 || updated.Grants[0] != disabledGrant {
		t.Fatalf("disabled personal credential grant replacement: %+v, %v", updated, err)
	}
	if _, err := service.SetStatus(ctx, actor, created.Record.ID, true); err != nil {
		t.Fatalf("personal credential re-enable: %v", err)
	}
	unrestricted, err := service.Create(ctx, actor, "all current access", nil)
	if err != nil || len(unrestricted.Grants) != 0 {
		t.Fatalf("unrestricted personal credential creation: %v", err)
	}
	list, err := service.List(ctx, actor)
	if err != nil || len(list) != 2 {
		t.Fatalf("personal metadata list: %v", err)
	}
	bearer, err := NewBearerAuthenticator(&bearerTokens{values: tokens.rows, users: users}, authority)
	if err != nil {
		t.Fatal(err)
	}
	token, err := bearer.authenticate(ctx, string(created.Credential.AccessToken.Bytes()))
	principal := authz.CredentialPrincipal(token)
	if err != nil || principal.ID != actor.ID || principal.CredentialID != created.Record.ID.String() {
		t.Fatalf("Dex-approved credential did not select its owner and ceiling: %v", err)
	}
	if _, err := service.Create(ctx, principal, "nested", []authz.CredentialGrant{grant}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatal("personal credential created another credential")
	}
	otherID := uuid.New()
	users[otherID] = db.UserRecord{ID: otherID, Status: "active"}
	if err := service.Delete(ctx, authz.User(otherID.String()), created.Record.ID); !errors.Is(err, db.ErrAPITokenNotFound) {
		t.Fatal("another user deleted a personal credential")
	}
	users[id] = db.UserRecord{ID: id, Status: "disabled"}
	if _, err := bearer.authenticate(ctx, string(created.Credential.AccessToken.Bytes())); !errors.Is(err, ErrBearerAuthentication) {
		t.Fatal("disabled owner's personal credential was accepted")
	}

}

type personalLookupFailure struct {
	*globalTokenTestRepository
	err error
}

func (r personalLookupFailure) APITokenByID(context.Context, uuid.UUID) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, r.err
}

type personalUserLookupFailure struct{ err error }

func (u personalUserLookupFailure) UserByID(context.Context, uuid.UUID) (db.UserRecord, error) {
	return db.UserRecord{}, u.err
}

func TestPersonalTokenAuthorizationDistinguishesUnavailableUsers(t *testing.T) {
	id := uuid.New()
	failure := errors.Join(db.ErrQuery, context.DeadlineExceeded)
	for _, test := range []struct {
		name  string
		users CredentialUsers
		want  error
	}{
		{name: "missing", users: personalUsers{}, want: authz.ErrForbidden},
		{name: "disabled", users: personalUsers{id: {ID: id, Status: "disabled"}}, want: authz.ErrForbidden},
		{name: "password change required", users: personalUsers{id: {ID: id, Status: "active", MustChangePassword: true}}, want: authz.ErrForbidden},
		{name: "lookup unavailable", users: personalUserLookupFailure{err: failure}, want: failure},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, err := NewPersonalTokenService(&globalTokenTestRepository{}, test.users, &personalRelationships{}, &fakeCredentialAuthority{}, globalTokenTestLocker{})
			if err != nil {
				t.Fatal(err)
			}
			_, err = service.List(t.Context(), authz.User(id.String()))
			if !errors.Is(err, test.want) || errors.Is(test.want, failure) && errors.Is(err, authz.ErrForbidden) {
				t.Fatalf("authorization error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestPersonalTokenMutationsPreserveLookupFailures(t *testing.T) {
	actorID := uuid.New()
	failure := errors.Join(db.ErrQuery, errors.New("lookup unavailable"))
	service, err := NewPersonalTokenService(personalLookupFailure{globalTokenTestRepository: &globalTokenTestRepository{}, err: failure}, personalUsers{actorID: {ID: actorID, Status: "active"}}, &personalRelationships{}, &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}, globalTokenTestLocker{})
	if err != nil {
		t.Fatal(err)
	}
	actor, tokenID := authz.User(actorID.String()), uuid.New()
	for name, mutation := range map[string]func() error{
		"replace grants": func() error { _, err := service.ReplaceGrants(t.Context(), actor, tokenID, nil); return err },
		"disable":        func() error { _, err := service.SetStatus(t.Context(), actor, tokenID, false); return err },
		"delete":         func() error { return service.Delete(t.Context(), actor, tokenID) },
	} {
		t.Run(name, func(t *testing.T) {
			if err := mutation(); !errors.Is(err, failure) || errors.Is(err, db.ErrAPITokenNotFound) {
				t.Fatalf("lookup failure = %v, want dependency failure", err)
			}
		})
	}
}

func TestPersonalTokenDeletionHidesMissingAndOtherOwnersTokens(t *testing.T) {
	actorID, tokenID := uuid.New(), uuid.New()
	for _, rows := range []map[uuid.UUID]db.APITokenRecord{
		{},
		{tokenID: {ID: tokenID, UserID: uuid.New()}},
	} {
		tokens := &globalTokenTestRepository{rows: rows}
		service, err := NewPersonalTokenService(tokens, personalUsers{actorID: {ID: actorID, Status: "active"}}, &personalRelationships{}, &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}, globalTokenTestLocker{})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.Delete(t.Context(), authz.User(actorID.String()), tokenID); !errors.Is(err, db.ErrAPITokenNotFound) {
			t.Fatalf("unowned token deletion = %v, want not found", err)
		}
	}
}
