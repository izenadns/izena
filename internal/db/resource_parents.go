package db

import (
	"bytes"
	"cmp"
	"context"
	"maps"
	"regexp"
	"slices"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// ParentRef identifies a resource namespace. Different kinds can use the same local ID.
type ParentRef struct {
	Kind string    `json:"kind"`
	ID   uuid.UUID `json:"id"`
}

var parentKind = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,62}$`)

func (r ParentRef) Valid() bool {
	return r.ID != uuid.Nil && parentKind.MatchString(r.Kind)
}

func CompareParents(a, b ParentRef) int {
	return cmp.Or(cmp.Compare(a.Kind, b.Kind), bytes.Compare(a.ID[:], b.ID[:]))
}

type ResourceRegistration struct {
	Parent        ParentRef
	EnvironmentID uuid.UUID
}

// EnvironmentTargets is nil for unrestricted access. Otherwise only listed
// parents are visible. A nil item set selects the entire parent.
type EnvironmentTargets map[ParentRef]map[string]bool

func (t EnvironmentTargets) WholeParent(parent ParentRef) bool {
	items, ok := t[parent]
	return t == nil || ok && items == nil
}

func (t EnvironmentTargets) Allows(parent ParentRef, item string) bool {
	return t.WholeParent(parent) || t[parent][item]
}

func (t EnvironmentTargets) Parents() []ParentRef {
	if t == nil {
		return nil
	}
	parents := slices.AppendSeq(make([]ParentRef, 0, len(t)), maps.Keys(t))
	slices.SortFunc(parents, CompareParents)
	return parents
}

// resourceSource is chosen before startup. A single-kind source can expose
// its native table directly without duplicating registrations.
type resourceSource struct {
	table       string
	kind        string
	auditColumn string
}

func (p *Pool) resourceParentQuery(q bun.IDB) *bun.SelectQuery {
	if p.resources.table == "" {
		// With no resource domain, a scoped grant has no live ancestor.
		return q.NewSelect().
			ColumnExpr("CAST(NULL AS text) AS kind, CAST(NULL AS uuid) AS id, CAST(NULL AS uuid) AS environment_id").
			ColumnExpr("CAST(NULL AS text) AS name").
			Where("FALSE")
	}
	query := q.NewSelect().Table(p.resources.table)
	if p.resources.kind == "" {
		query.Column("kind")
	} else {
		query.ColumnExpr("? AS kind", p.resources.kind)
	}
	return query.Column("id", "environment_id", "name")
}

// ResourceParents resolves only the requested live parent registrations.
func (p *Pool) ResourceParents(ctx context.Context, parents []ParentRef) (map[ParentRef]uuid.UUID, error) {
	if len(parents) == 0 {
		return nil, nil
	}
	q, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	keys := make([][2]any, 0, len(parents))
	for _, parent := range parents {
		keys = append(keys, [2]any{parent.Kind, parent.ID})
	}
	var rows []struct {
		Kind              string
		ID, EnvironmentID uuid.UUID
	}
	err = q.NewSelect().TableExpr("(?) AS registrations", p.resourceParentQuery(q)).
		Column("kind", "id", "environment_id").
		Where("(kind, id) IN ?", bun.Tuple(keys)).Scan(ctx, &rows)
	if err != nil {
		return nil, queryError("load resource parents", err)
	}
	result := make(map[ParentRef]uuid.UUID, len(rows))
	for _, row := range rows {
		result[ParentRef{Kind: row.Kind, ID: row.ID}] = row.EnvironmentID
	}
	return result, nil
}
