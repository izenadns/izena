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

type personalTestSessions struct {
	session.Store
	session.IdentityResolver
	session.BrowserAuthority
	userID uuid.UUID
}

func (s personalTestSessions) SessionBinding(_ context.Context, id string, _ []byte) (db.SessionBinding, db.UserRecord, error) {
	if id != s.userID.String() {
		return db.SessionBinding{}, db.UserRecord{}, db.ErrSessionNotFound
	}
	user := db.UserRecord{ID: s.userID, IdentityProvider: "local", Status: "active"}
	return db.SessionBinding{DexSessionID: id, CSRFSecret: user.ID[:]}, user, nil
}

func (personalTestSessions) CurrentSession(_ context.Context, proof string, bind func(session.AuthoritySession) (bool, error)) (session.AuthoritySession, error) {
	native := session.AuthoritySession{ID: proof, AccountID: proof, Provider: "local", IdleExpiresAt: time.Now().Add(time.Minute), AbsoluteExpiresAt: time.Now().Add(time.Hour)}
	_, err := bind(native)
	return native, err
}

type personalTestBrowser struct{ sessions *session.Service }

func newPersonalTestBrowser(t *testing.T, userID uuid.UUID) (context.Context, personalTestBrowser) {
	t.Helper()
	bindings := personalTestSessions{userID: userID}
	sessions, err := session.NewService(bindings, bindings, bindings, session.Config{AdmissionLocker: globalTokenTestLocker{},
		LoginStateTimeout: time.Minute, CookieName: "session",
	})
	if err != nil {
		t.Fatal(err)
	}
	browser, err := sessions.Current(t.Context(), userID.String(), "")
	if err != nil {
		t.Fatal(err)
	}
	return session.WithBrowserSession(t.Context(), browser), personalTestBrowser{sessions}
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
	ctx, browser := newPersonalTestBrowser(t, owner)
	service, err := NewPersonalTokenService(tokens, relationships, authority, browser)
	if err != nil {
		t.Fatal(err)
	}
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
			id, other := uuid.New(), uuid.New()
			tokens := &globalTokenTestRepository{rows: map[uuid.UUID]db.APITokenRecord{
				other: {ID: other, UserID: uuid.New(), Status: db.APITokenActive},
			}}
			authority := &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}
			ctx, browser := newPersonalTestBrowser(t, id)
			service, err := NewPersonalTokenService(tokens, &personalRelationships{}, authority, browser)
			if err != nil {
				t.Fatal(err)
			}
			created, err := service.Create(ctx, "cli", nil)
			if err != nil || created.Metadata.Grants == nil || len(created.Metadata.Grants) != 0 {
				t.Fatalf("credential without explicit grants: %v", err)
			}
			listed, err := service.List(ctx)
			if err != nil || len(listed) != 1 || listed[0].ID != created.Metadata.ID || listed[0].UserID != id || listed[0].Status != db.APITokenActive {
				t.Fatalf("personal token list = %+v, %v, want the browser owner's active credential", listed, err)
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
			if tokens.rows[other].ID != other {
				t.Fatal("revocation removed another owner's credential")
			}
			_, retained := tokens.rows[created.Metadata.ID]
			if retained != deleteUser {
				t.Fatalf("credential reference retained = %t, want %t", retained, deleteUser)
			}
		})
	}
}

func TestPersonalCredentialRequiresValidNameAndReservationBeforeIssuance(t *testing.T) {
	id := uuid.New()
	original := errors.New("token storage failed")
	tokens := personalCreateFailure{globalTokenTestRepository: &globalTokenTestRepository{}, err: original}
	authority := &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}
	ctx, browser := newPersonalTestBrowser(t, id)
	service, err := NewPersonalTokenService(tokens, &personalRelationships{}, authority, browser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(ctx, "CLI\x00API", nil); !errors.Is(err, ErrInvalidAPIToken) {
		t.Fatalf("invalid personal token name = %v, want input error", err)
	}
	if _, err := service.Create(ctx, "cli", []db.CredentialGrant{{EnvironmentID: uuid.New(), Role: string(authz.RelationViewer)}}); !errors.Is(err, original) {
		t.Fatalf("failed creation = %v, want original storage error", err)
	}
	if authority.createCalls != 0 {
		t.Fatalf("failed reservation called Dex: %d", authority.createCalls)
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
	user := db.UserRecord{ID: id, Status: "active", IdentityProvider: "local"}
	verified, _ := newPersonalTestBrowser(t, id)
	service, err := NewPersonalTokenService(&globalTokenTestRepository{}, &personalRelationships{}, &fakeCredentialAuthority{}, globalTokenTestLocker{})
	if err != nil {
		t.Fatal(err)
	}
	unverified := session.WithBrowserSession(t.Context(), session.BrowserSession{User: user})
	pending, ok := session.BrowserSessionFromContext(verified)
	if !ok {
		t.Fatal("missing verified browser session")
	}
	pending.User.MustChangePassword = true
	for _, ctx := range []context.Context{t.Context(), unverified, session.WithBrowserSession(verified, pending)} {
		if _, err := service.List(ctx); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("personal token list = %v, want forbidden", err)
		}
	}
	if _, err := service.Create(verified, "cli", nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("creation without live revalidation = %v, want forbidden", err)
	}
}

func TestPersonalTokenMutationsPreserveLookupFailures(t *testing.T) {
	actorID := uuid.New()
	failure := errors.Join(db.ErrQuery, errors.New("lookup unavailable"))
	ctx, browser := newPersonalTestBrowser(t, actorID)
	service, err := NewPersonalTokenService(personalLookupFailure{globalTokenTestRepository: &globalTokenTestRepository{}, err: failure}, &personalRelationships{}, &fakeCredentialAuthority{tokens: make(map[string]uuid.UUID)}, browser)
	if err != nil {
		t.Fatal(err)
	}
	tokenID := uuid.New()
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
	ctx, browser := newPersonalTestBrowser(t, actorID)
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
