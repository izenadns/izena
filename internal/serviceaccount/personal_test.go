package serviceaccount

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/session"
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

func (*globalTokenTestRepository) ResourceParents(context.Context, []db.ParentRef) (map[db.ParentRef]uuid.UUID, error) {
	return nil, nil
}

type personalUsers map[uuid.UUID]db.UserRecord

type personalTestSessions struct {
	session.Store
	session.IdentityResolver
	session.BrowserAuthority
	users personalUsers
}

func (s personalTestSessions) SessionBinding(_ context.Context, id string, _ []byte) (db.SessionBinding, db.UserRecord, error) {
	userID, err := uuid.Parse(id)
	user, ok := s.users[userID]
	if err != nil || !ok {
		return db.SessionBinding{}, db.UserRecord{}, db.ErrSessionNotFound
	}
	return db.SessionBinding{}, user, nil
}

func (personalTestSessions) CurrentSession(_ context.Context, proof string, bind func(string) (bool, error)) (session.AuthoritySession, error) {
	_, err := bind(proof)
	return session.AuthoritySession{ID: proof}, err
}

type personalTestBrowser struct{ sessions *session.Service }

func newPersonalTestBrowser(t *testing.T, users personalUsers) personalTestBrowser {
	t.Helper()
	bindings := personalTestSessions{users: users}
	sessions, err := session.NewService(bindings, bindings, bindings, session.Config{
		AdmissionLocker: globalTokenTestLocker{}, LoginStateTimeout: time.Minute, CookieName: "session",
	})
	if err != nil {
		t.Fatal(err)
	}
	return personalTestBrowser{sessions}
}

func (b personalTestBrowser) context(t *testing.T, user uuid.UUID) context.Context {
	t.Helper()
	browser, err := b.sessions.Current(t.Context(), user.String(), "")
	if err != nil {
		t.Fatal(err)
	}
	return session.WithBrowserSession(t.Context(), browser)
}

func (b personalTestBrowser) Lock(ctx context.Context, mutate func(context.Context) error) error {
	browser, ok := session.BrowserSessionFromContext(ctx)
	if !ok {
		return mutate(ctx)
	}
	scope, cancel := context.WithCancel(ctx)
	defer cancel()
	verified, err := b.sessions.Revalidate(scope, browser)
	if err != nil {
		return err
	}
	return mutate(session.WithBrowserSession(scope, verified))
}

type personalRelationships struct {
	validationErr error
}

func (r *personalRelationships) ValidateCredentialGrants(context.Context, uuid.UUID, []db.CredentialGrant, map[db.ParentRef]uuid.UUID) error {
	return r.validationErr
}

func TestPersonalTokenGrantChangesRespectOwnerAccess(t *testing.T) {
	owner := uuid.New()
	tokens := &globalTokenTestRepository{}
	authority := &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}
	relationships := &personalRelationships{validationErr: authz.ErrForbidden}
	browser := newPersonalTestBrowser(t, personalUsers{owner: {ID: owner, Status: "active"}})
	service, err := NewPersonalTokenService(tokens, relationships, authority, browser)
	if err != nil {
		t.Fatal(err)
	}
	ctx := browser.context(t, owner)
	grants := []db.CredentialGrant{{EnvironmentID: uuid.New(), Role: string(authz.RelationViewer)}}
	if _, err := service.Create(ctx, "denied", grants); !errors.Is(err, authz.ErrForbidden) || authority.createCalls != 0 {
		t.Fatal("ceiling above owner access issued a credential")
	}
	relationships.validationErr = nil
	issued, err := service.Create(ctx, "cli", grants)
	if err != nil {
		t.Fatal(err)
	}
	relationships.validationErr = authz.ErrInvalidCredentialGrant
	replacement := []db.CredentialGrant{{EnvironmentID: uuid.New(), Role: string(authz.RelationOperator)}}
	if _, err := service.Create(ctx, "rejected", replacement); !errors.Is(err, ErrInvalidAPIToken) {
		t.Fatalf("invalid issuance error = %v", err)
	}
	if _, err := service.ReplaceGrants(ctx, issued.Metadata.ID, replacement); !errors.Is(err, ErrInvalidAPIToken) {
		t.Fatalf("invalid replacement error = %v", err)
	}
	if saved := tokens.rows[issued.Metadata.ID].Grants; !slices.Equal(saved, grants) || authority.createCalls != 1 {
		t.Fatalf("rejected changes affected credentials or permissions: %v", saved)
	}
	relationships.validationErr = nil
	if _, err := service.SetStatus(ctx, issued.Metadata.ID, false); err != nil {
		t.Fatal(err)
	}
	updated, err := service.ReplaceGrants(ctx, issued.Metadata.ID, replacement)
	if err != nil || updated.ID != issued.Metadata.ID || updated.DisabledAt == nil {
		t.Fatalf("disabled credential did not retain replacement scope and status: %v", err)
	}
	if !slices.Equal(updated.Grants, replacement) {
		t.Fatalf("updated scope = %v; want %v", updated.Grants, replacement)
	}
}

type personalCreateFailure struct {
	*globalTokenTestRepository
	err error
}

func (r personalCreateFailure) CreateAPIToken(context.Context, db.APITokenRecord) error {
	return r.err
}

func TestPersonalCredentialRevocation(t *testing.T) {
	for _, deleteUser := range []bool{false, true} {
		t.Run(map[bool]string{false: "token", true: "user"}[deleteUser], func(t *testing.T) {
			id := uuid.New()
			tokens := &globalTokenTestRepository{}
			authority := &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}
			relationships := &personalRelationships{}
			browser := newPersonalTestBrowser(t, personalUsers{id: {ID: id, Status: "active"}})
			service, err := NewPersonalTokenService(tokens, relationships, authority, browser)
			if err != nil {
				t.Fatal(err)
			}
			ctx := browser.context(t, id)
			created, err := service.Create(ctx, "cli", nil)
			if err != nil {
				t.Fatal(err)
			}
			if deleteUser {
				err = RevokeOwnerCredentials(t.Context(), authority, []db.APITokenRecord{created.Metadata})
			} else {
				err = service.Delete(ctx, created.Metadata.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(authority.tokens) != 0 {
				t.Fatal("issuer credential still active")
			}
			_, retained := tokens.rows[created.Metadata.ID]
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
	browser := newPersonalTestBrowser(t, personalUsers{id: {ID: id, Status: "active"}})
	service, err := NewPersonalTokenService(tokens, relationships, authority, browser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(browser.context(t, id), "cli", []db.CredentialGrant{{EnvironmentID: uuid.New(), Role: string(authz.RelationViewer)}}); !errors.Is(err, original) {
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
		tokens.rows[tokenID] = db.APITokenRecord{ID: tokenID, UserID: id, Grants: []db.CredentialGrant{}}
	}
	browser := newPersonalTestBrowser(t, personalUsers{id: {ID: id, Status: "active"}})
	service, err := NewPersonalTokenService(tokens, &personalRelationships{}, &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}, browser)
	if err != nil {
		t.Fatal(err)
	}
	ctx := browser.context(t, id)
	issued, err := service.Create(ctx, "next credential", nil)
	if err != nil || issued.Metadata.Grants == nil || len(issued.Metadata.Grants) != 0 {
		t.Fatalf("unrestricted credential creation: %v", err)
	}
	listed, err := service.List(ctx)
	if err != nil || len(listed) != 1001 {
		t.Fatalf("complete token list = %d, %v, want 1001", len(listed), err)
	}
}

type personalLookupFailure struct {
	*globalTokenTestRepository
	err error
}

func (r personalLookupFailure) APITokenByID(context.Context, uuid.UUID) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, r.err
}

func (r personalLookupFailure) SetAPITokenStatus(context.Context, db.APITokenRecord, db.APITokenStatus, time.Time) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, r.err
}

func TestPersonalTokensRequireVerifiedBrowser(t *testing.T) {
	id := uuid.New()
	user := db.UserRecord{ID: id, Status: "active"}
	browser := newPersonalTestBrowser(t, personalUsers{id: user})
	service, err := NewPersonalTokenService(&globalTokenTestRepository{}, &personalRelationships{}, &fakeCredentialAuthority{}, globalTokenTestLocker{})
	if err != nil {
		t.Fatal(err)
	}
	unverified := session.WithBrowserSession(t.Context(), session.BrowserSession{User: user})
	for _, ctx := range []context.Context{t.Context(), unverified} {
		if _, err := service.List(ctx); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("unverified list = %v, want forbidden", err)
		}
	}
	if _, err := service.Create(browser.context(t, id), "cli", nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("creation without live revalidation = %v, want forbidden", err)
	}
}

func TestPersonalTokenMutationsPreserveLookupFailures(t *testing.T) {
	actorID := uuid.New()
	failure := errors.Join(db.ErrQuery, errors.New("lookup unavailable"))
	browser := newPersonalTestBrowser(t, personalUsers{actorID: {ID: actorID, Status: "active"}})
	service, err := NewPersonalTokenService(personalLookupFailure{globalTokenTestRepository: &globalTokenTestRepository{}, err: failure}, &personalRelationships{}, &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}, browser)
	if err != nil {
		t.Fatal(err)
	}
	ctx, tokenID := browser.context(t, actorID), uuid.New()
	for name, mutation := range map[string]func() error{
		"replace grants": func() error { _, err := service.ReplaceGrants(ctx, tokenID, nil); return err },
		"disable":        func() error { _, err := service.SetStatus(ctx, tokenID, false); return err },
		"delete":         func() error { return service.Delete(ctx, tokenID) },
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
	browser := newPersonalTestBrowser(t, personalUsers{actorID: {ID: actorID, Status: "active"}})
	ctx := browser.context(t, actorID)
	for _, rows := range []map[uuid.UUID]db.APITokenRecord{
		{},
		{tokenID: {ID: tokenID, UserID: uuid.New()}},
		{tokenID: {ID: tokenID, ServiceAccountID: actorID}},
	} {
		tokens := &globalTokenTestRepository{rows: rows}
		service, err := NewPersonalTokenService(tokens, &personalRelationships{}, &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}, browser)
		if err != nil {
			t.Fatal(err)
		}
		if err := service.Delete(ctx, tokenID); !errors.Is(err, db.ErrAPITokenNotFound) {
			t.Fatalf("unowned token deletion = %v, want not found", err)
		}
	}
}
