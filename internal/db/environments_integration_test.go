//go:build integration

package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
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
