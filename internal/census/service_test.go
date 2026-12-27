package census

import (
	"context"
	"errors"
	"maps"
	"testing"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type fakeAuthorizer struct{}

func (fakeAuthorizer) CheckBrowser(context.Context, uuid.UUID) error { return nil }

func (fakeAuthorizer) AuthorizeEnvironmentView(ctx context.Context, principal authz.Principal, env uuid.UUID, list authz.EnvironmentPathLister) (authz.EnvironmentReadScope, error) {
	paths, err := list(ctx, principal, env, authz.RelationViewer)
	return authz.EnvironmentReadScope{Unrestricted: len(paths) == 0, Paths: paths}, err
}

type fakePathLister map[authz.Resource]authz.Relation

func (f fakePathLister) ListEnvironmentPaths(context.Context, authz.Principal, uuid.UUID, ...authz.Relation) (map[authz.Resource]authz.Relation, error) {
	return maps.Clone(f), nil
}

type testStore struct {
	env     uuid.UUID
	parents map[db.ParentRef]bool
}

func (s testStore) ResourceParents(_ context.Context, ids []db.ParentRef) (map[db.ParentRef]uuid.UUID, error) {
	result := make(map[db.ParentRef]uuid.UUID, len(ids))
	for _, id := range ids {
		if s.parents[id] {
			result[id] = s.env
		}
	}
	return result, nil
}

func TestCensusWithholdsResultsWhenAccessNarrowsDuringRead(t *testing.T) {
	env, missing := uuid.New(), uuid.New()
	parent := db.ParentRef{Kind: "fixture.parent", ID: uuid.New()}
	actor := authz.User(uuid.New())
	paths := fakePathLister{}
	data := testStore{env: env, parents: map[db.ParentRef]bool{parent: true}}
	s, err := NewService(data, fakeAuthorizer{}, paths.ListEnvironmentPaths, func(_ context.Context, id uuid.UUID, targets db.EnvironmentTargets, days int) (Snapshot, error) {
		if id == missing {
			return Snapshot{}, nil
		}
		if id != env || days != AuditWindowDays {
			t.Fatal("unexpected overview query")
		}
		switch {
		case targets == nil:
			paths[authz.Parent(env, parent)] = authz.RelationViewer
		case targets.WholeParent(parent):
			clear(paths)
			paths[authz.Item(env, authz.ResourceTarget{Parent: parent, ItemID: "single"})] = authz.RelationViewer
		case !targets.Allows(parent, "single") || targets.Allows(parent, "hidden"):
			t.Fatal("unexpected item scope")
		}
		return Snapshot{Environments: []Environment{{ID: env}}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Environment(t.Context(), actor, uuid.Nil); !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("nil environment: %v", err)
	}
	if _, err := s.Environment(t.Context(), actor, missing); !errors.Is(err, authz.ErrNotFound) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing environment: %v", err)
	}
	for range 2 {
		if view, err := s.Environment(t.Context(), actor, env); !errors.Is(err, authz.ErrForbidden) || len(view.AuditActivity) > 0 {
			t.Fatalf("overview after access narrowed: %+v, %v", view, err)
		}
	}
	if view, err := s.Environment(t.Context(), actor, env); err != nil || len(view.AuditActivity) != AuditWindowDays {
		t.Fatalf("stable selected item scope: %d days, %v", len(view.AuditActivity), err)
	}
	delete(data.parents, parent)
	if _, err := s.Environment(t.Context(), actor, env); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("selected item with a missing parent: %v, want forbidden", err)
	}
}
