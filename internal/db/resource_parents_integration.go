//go:build integration

package db

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// UseTestParents selects a unique relation before this pool starts.
func (p *Pool) UseTestParents() {
	p.resources = resourceSource{table: "test_parents_" + uuid.NewString()}
}

// CreateTestParents runs after migration. A connection-local temporary table
// would not be visible to reads borrowing other sessions from the pool.
func (p *Pool) CreateTestParents(t *testing.T) {
	t.Helper()
	q, err := p.queries(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	table := bun.Ident(p.resources.table)
	_, err = q.NewRaw(`CREATE TABLE ? (
        kind text NOT NULL, id uuid NOT NULL, environment_id uuid NOT NULL,
        name text NOT NULL, PRIMARY KEY (kind,id)
    )`, table).Exec(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := q.NewRaw("DROP TABLE ?", table).Exec(context.WithoutCancel(t.Context())); err != nil {
			t.Errorf("drop test parents: %v", err)
		}
	})
}

func (p *Pool) RegisterTestParent(ctx context.Context, parent ParentRef, env uuid.UUID, name string) error {
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	_, err = q.NewRaw("INSERT INTO ? (kind,id,environment_id,name) VALUES (?,?,?,?)",
		bun.Ident(p.resources.table), parent.Kind, parent.ID, env, name).Exec(ctx)
	return err
}

func (p *Pool) DetachTestParent(ctx context.Context, parent ParentRef) error {
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	_, err = q.NewRaw("DELETE FROM ? WHERE kind=? AND id=?", bun.Ident(p.resources.table), parent.Kind, parent.ID).Exec(ctx)
	return err
}
