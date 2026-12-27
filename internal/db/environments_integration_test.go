//go:build integration

package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
)

func TestEnvironmentPagesFilterBeforeCountAndOffset(t *testing.T) {
	p := repository(t)
	ctx := context.WithoutCancel(t.Context())
	first, second := uuid.New(), uuid.New()
	if first.String() > second.String() {
		first, second = second, first
	}
	createdAt := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	updatedAt := time.Date(2021, 2, 3, 4, 5, 6, 0, time.UTC)
	for _, id := range []uuid.UUID{first, second, uuid.New()} {
		created, err := p.CreateEnvironment(ctx, db.EnvironmentRecord{ID: id, Name: "literal_%" + id.String(), CreatedAt: createdAt, UpdatedAt: updatedAt})
		if err != nil {
			t.Fatal(err)
		}
		if !created.CreatedAt.Equal(createdAt) || !created.UpdatedAt.Equal(updatedAt) {
			t.Fatalf("created environment timestamps = %s / %s, want supplied %s / %s", created.CreatedAt, created.UpdatedAt, createdAt, updatedAt)
		}
		t.Cleanup(func() { _ = p.DeleteEnvironment(ctx, id) })
	}
	items, total, err := p.ListEnvironments(ctx, "literal_%", []uuid.UUID{first, second}, nil, 1, 1)
	if err != nil || len(items) != 1 || total != 2 || items[0].ID != second {
		t.Fatalf("filtered environment page = %v, %d, %v", items, total, err)
	}
	items, total, err = p.ListEnvironments(ctx, "", []uuid.UUID{}, nil, 100, 0)
	if err != nil || len(items) != 0 || total != 0 {
		t.Fatalf("empty visibility = %v, %d, %v", items, total, err)
	}
	items, total, err = p.ListEnvironments(ctx, first.String(), nil, nil, 100, 0)
	if err != nil || len(items) != 1 || total != 1 || items[0].ID != first {
		t.Fatalf("unrestricted search = %v, %d, %v", items, total, err)
	}
	unknown := db.ParentRef{Kind: "unknown", ID: first}
	parents, err := p.ResourceParents(ctx, []db.ParentRef{unknown})
	if err != nil || len(parents) != 0 {
		t.Fatalf("unregistered parent = %v, %v", parents, err)
	}
	items, total, err = p.ListEnvironments(ctx, "", nil, []db.ResourceRegistration{{Parent: unknown, EnvironmentID: first}}, 100, 0)
	if err != nil || len(items) != 0 || total != 0 {
		t.Fatalf("unregistered scope = %v, %d, %v", items, total, err)
	}
	updatedAt = updatedAt.Add(time.Hour)
	updated, err := p.UpdateEnvironment(ctx, db.EnvironmentRecord{ID: first, Name: "Renamed", UpdatedAt: updatedAt})
	if err != nil {
		t.Fatal(err)
	}
	if !updated.CreatedAt.Equal(createdAt) || !updated.UpdatedAt.Equal(updatedAt) {
		t.Fatalf("updated environment timestamps = %s / %s, want preserved creation and supplied update", updated.CreatedAt, updated.UpdatedAt)
	}
	if err := p.DeleteEnvironment(ctx, uuid.New()); !errors.Is(err, db.ErrEnvironmentNotFound) {
		t.Fatalf("delete missing environment = %v, want not found", err)
	}
}

func TestScopedEnvironmentPagesRequireLiveTypedParents(t *testing.T) {
	pool := dbtest.OpenWithParents(t, db.TestDatabaseURL(t), 4)
	tx, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) })
	ctx := db.WithTransaction(t.Context(), tx)
	id, first, second := uuid.New(), uuid.New(), uuid.New()
	now := time.Now().UTC()
	primary, peer := db.ParentRef{Kind: "primary", ID: id}, db.ParentRef{Kind: "peer", ID: id}
	for ref, env := range map[db.ParentRef]uuid.UUID{primary: first, peer: second} {
		if _, err := pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: env, Name: ref.Kind, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if err := pool.RegisterTestParent(ctx, ref, env, ref.Kind); err != nil {
			t.Fatal(err)
		}
	}
	refs := []db.ParentRef{primary, peer}
	parents, err := pool.ResourceParents(ctx, refs)
	if err != nil || len(parents) != 2 || parents[primary] != first || parents[peer] != second {
		t.Fatalf("typed registrations = %v, %v", parents, err)
	}
	paths := []db.ResourceRegistration{{Parent: primary, EnvironmentID: first}, {Parent: primary, EnvironmentID: second}}
	page, total, err := pool.ListEnvironments(ctx, "prim", nil, paths, 1, 0)
	if err != nil || total != 1 || len(page) != 1 || page[0].ID != first {
		t.Fatalf("scoped environment page = %+v, %d, %v", page, total, err)
	}
	emptyPage := func(search string, scoped []db.ResourceRegistration) {
		t.Helper()
		page, total, err := pool.ListEnvironments(ctx, search, nil, scoped, 1, 0)
		if err != nil || total != 0 || len(page) != 0 {
			t.Fatalf("unexpected scoped page for %q and %v = %+v, %d, %v", search, scoped, page, total, err)
		}
	}
	emptyPage("", paths[1:])
	emptyPage("peer", paths)
	if err := pool.DetachTestParent(ctx, primary); err != nil {
		t.Fatal(err)
	}
	parents, err = pool.ResourceParents(ctx, refs)
	if err != nil || len(parents) != 1 || parents[peer] != second {
		t.Fatalf("registrations after detach = %v, %v", parents, err)
	}
	emptyPage("", paths)

	// A native, single-kind table has no kind column and owns the reference.
	if _, err := tx.Exec(ctx, `CREATE TABLE fixed_parents (
		id uuid primary key, environment_id uuid not null references environments(id) on delete restrict,
		name text not null
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO fixed_parents VALUES (?, ?, 'fixed')", id, first); err != nil {
		t.Fatal(err)
	}
	pool.UseFixedTestParents("fixed_parents", primary.Kind)
	parents, err = pool.ResourceParents(ctx, refs)
	if err != nil || len(parents) != 1 || parents[primary] != first {
		t.Fatalf("single-kind registration = %v, %v", parents, err)
	}
	if err := pool.DeleteEnvironment(ctx, first); !errors.Is(err, db.ErrEnvironmentDependencies) {
		t.Fatalf("delete environment with live dependency: %v", err)
	}
}
