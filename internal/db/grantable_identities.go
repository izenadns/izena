package db

import (
	"context"
	"math"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db/sqlc"
)

type GrantableIdentityRecord struct {
	ID    uuid.UUID
	Kind  string
	Name  string
	Email string
}

// ListGrantableIdentities reads one bounded page across the active global
// directories. The count and page share a PostgreSQL statement snapshot,
// including when the requested offset is past the final identity.
func (p *Pool) ListGrantableIdentities(ctx context.Context, search, kind string, limit, offset int) ([]GrantableIdentityRecord, int64, error) {
	if limit < 1 || limit > 100 || offset < 0 || offset > math.MaxInt32 {
		return nil, 0, ErrQuery
	}
	rows, err := p.queries(ctx).ListGrantableIdentities(ctx, sqlc.ListGrantableIdentitiesParams{
		Search: search, PrincipalKind: kind, PageLimit: int32(limit), PageOffset: int32(offset), //nolint:gosec // pagination is bounded above
	})
	if err != nil {
		return nil, 0, &Error{Operation: "list grantable identities", Kind: ErrQuery, cause: err}
	}
	items := make([]GrantableIdentityRecord, 0, len(rows))
	var total int64
	for _, row := range rows {
		total = row.Total
		if row.ID.Valid {
			items = append(items, GrantableIdentityRecord{ID: uuidFromParam(row.ID), Kind: row.Kind, Name: row.Name, Email: row.Email})
		}
	}
	return items, total, nil
}
