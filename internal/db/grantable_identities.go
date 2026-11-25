package db

import (
	"context"
	"math"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

type GrantIdentityRecord struct {
	ID     uuid.UUID
	Kind   string
	Name   string
	Email  string
	Active bool
}

const grantIdentityDirectory = `
SELECT id, 'user' AS kind, display_name AS name, email, normalized_email, '' AS description, status = 'active' AS active FROM users
UNION ALL
SELECT id, 'group', name, '', '', description, TRUE FROM "groups"
UNION ALL
SELECT id, 'service_account', name, '', '', description, status = 'active' FROM service_accounts`

// GrantIdentities resolves the directory records referenced by OpenFGA grants.
func (p *Pool) GrantIdentities(ctx context.Context, idsByKind map[string][]uuid.UUID) ([]GrantIdentityRecord, error) {
	if len(idsByKind) == 0 {
		return nil, nil
	}
	db, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	query := db.NewSelect().With("identities", db.NewRaw(grantIdentityDirectory)).Table("identities").
		Column("id", "kind", "name", "email", "active").OrderExpr("kind COLLATE ?, id", p.binaryCollation())
	for kind, ids := range idsByKind {
		query.WhereOr("(kind = ? AND id IN (?))", kind, bun.List(ids))
	}
	var records []GrantIdentityRecord
	err = query.Scan(ctx, &records)
	return records, queryError("load grant identities", err)
}

// ListGrantableIdentities reads the count and requested page in one statement,
// including when the offset is past the final identity.
func (p *Pool) ListGrantableIdentities(ctx context.Context, search, kind string, limit, offset int) ([]GrantIdentityRecord, int64, error) {
	if limit < 1 || limit > 100 || offset < 0 || offset > math.MaxInt32 {
		return nil, 0, ErrQuery
	}
	db, err := p.queries(ctx)
	if err != nil {
		return nil, 0, err
	}
	identities := db.NewSelect().TableExpr("(?) AS directory", db.NewRaw(grantIdentityDirectory)).
		Column("id", "kind", "name", "email").Where("active")
	if kind != "" {
		identities.Where("kind = ?", kind)
	}
	p.matchAny(identities, search, "name", "email", "normalized_email", "description")

	collation := p.binaryCollation()
	totalQuery := db.NewSelect().Table("identities").ColumnExpr("COUNT(*) AS total")
	page := db.NewSelect().Table("identities").
		OrderExpr("name COLLATE ?, kind COLLATE ?, id", collation, collation).Limit(int64(limit)).Offset(int64(offset))
	var rows []struct {
		ID    uuid.NullUUID
		Kind  string
		Name  string
		Email string
		Total int64
	}
	err = db.NewSelect().With("identities", identities).With("identity_total", totalQuery).With("identity_page", page).
		Table("identity_total").Join("LEFT JOIN identity_page AS page ON TRUE").
		Column("page.id", "page.kind", "page.name", "page.email", "identity_total.total").
		OrderExpr("page.name COLLATE ?, page.kind COLLATE ?, page.id", collation, collation).Scan(ctx, &rows)
	if err != nil {
		return nil, 0, queryError("list grantable identities", err)
	}
	items := make([]GrantIdentityRecord, 0, len(rows))
	var total int64
	for _, row := range rows {
		total = row.Total
		if row.ID.Valid {
			items = append(items, GrantIdentityRecord{ID: row.ID.UUID, Kind: row.Kind, Name: row.Name, Email: row.Email, Active: true})
		}
	}
	return items, total, nil
}
