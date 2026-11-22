package db

import (
	"context"
	"math"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

type GrantableIdentityRecord struct {
	ID    uuid.UUID
	Kind  string
	Name  string
	Email string
}

// ListGrantableIdentities reads the count and requested page in one statement,
// including when the offset is past the final identity.
func (p *Pool) ListGrantableIdentities(ctx context.Context, search, kind string, limit, offset int) ([]GrantableIdentityRecord, int64, error) {
	if limit < 1 || limit > 100 || offset < 0 || offset > math.MaxInt32 {
		return nil, 0, ErrQuery
	}
	db, err := p.queries(ctx)
	if err != nil {
		return nil, 0, err
	}
	var identities *bun.SelectQuery
	for _, source := range []struct {
		kind, table, name string
		searchColumns     []string
	}{
		{"user", "users", "display_name", []string{"display_name", "email", "normalized_email"}},
		{"group", "groups", "name", []string{"name", "description"}},
		{"service_account", "service_accounts", "name", []string{"name", "description"}},
	} {
		if kind != "" && kind != source.kind {
			continue
		}
		selection := db.NewSelect().Table(source.table).Column("id").
			ColumnExpr("CAST(? AS text) AS kind", source.kind).ColumnExpr("? AS name", bun.Ident(source.name))
		if source.kind == "user" {
			selection.Column("email")
		} else {
			selection.ColumnExpr("CAST('' AS text) AS email")
		}
		if source.kind != "group" {
			selection.Where("status = 'active'")
		}
		p.matchAny(selection, search, source.searchColumns...)
		if identities == nil {
			identities = selection
		} else {
			identities.UnionAll(selection)
		}
	}
	items := make([]GrantableIdentityRecord, 0)
	if identities == nil {
		return items, 0, nil
	}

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
	var total int64
	for _, row := range rows {
		total = row.Total
		if row.ID.Valid {
			items = append(items, GrantableIdentityRecord{ID: row.ID.UUID, Kind: row.Kind, Name: row.Name, Email: row.Email})
		}
	}
	return items, total, nil
}
