package access

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

// Administration resolves owner-retention candidates against the application
// database. Its callers hold the shared mutation lock through the change.
type Administration struct {
	*authz.RelationshipAdapter
	store *db.Pool
}

func NewAdministration(relationships *authz.RelationshipAdapter, store *db.Pool) Administration {
	return Administration{RelationshipAdapter: relationships, store: store}
}

func (a Administration) EnsureAdministrationRetainedAfterRemoval(ctx context.Context, principal authz.Principal, eligible *bool) error {
	affected, err := a.AffectedOwnerEnvironments(ctx, principal, eligible)
	if err != nil || len(affected) == 0 {
		return err
	}
	verified, _, err := a.store.ListEnvironments(ctx, "", affected, nil, 0, 0)
	if err != nil {
		return errors.Join(authz.ErrAuthorizationStore, err)
	}
	live := make([]uuid.UUID, 0, len(verified))
	for _, environment := range verified {
		live = append(live, environment.ID)
	}
	return a.CheckEnvironmentOwnersAfterRemoval(ctx, principal, live)
}
