package authz

import (
	"context"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
)

// ReadEnvironmentGrants returns persisted grants for one principal, or all
// principals when no principal is supplied.
func (a *RelationshipAdapter) ReadEnvironmentGrants(ctx context.Context, environmentID uuid.UUID, principal Principal) ([]Relationship, error) {
	var grants []Relationship
	err := a.walkResourceGrants(ctx, Environment(environmentID), principal, func(_ *openfgav1.TupleKey, grant Relationship) {
		grants = append(grants, grant)
	})
	if err != nil {
		return nil, err
	}
	return grants, nil
}

func (a *RelationshipAdapter) walkResourceGrants(ctx context.Context, resource Resource, principal Principal, visit func(*openfgav1.TupleKey, Relationship)) error {
	object, err := resource.tupleValue()
	if err != nil || resource.Kind == ResourceSystem {
		return ErrInvalidResource
	}
	user, err := principal.tupleValue()
	if err != nil && principal != (Principal{}) {
		return err
	}
	filter := storage.ReadFilter{Object: object, User: user}
	if resource.Kind == ResourceZone {
		return a.walkGrants(ctx, filter, uuid.Nil, visit)
	}
	if resource.ServerID == uuid.Nil {
		if err := a.walkGrants(ctx, filter, resource.EnvironmentID, visit); err != nil {
			return err
		}
	}
	filter.Object = "zone:"
	return a.walkGrants(ctx, filter, resource.EnvironmentID, func(key *openfgav1.TupleKey, grant Relationship) {
		if resource.ServerID == uuid.Nil || grant.Resource.ServerID == resource.ServerID {
			visit(key, grant)
		}
	})
}

// EnsureEnvironmentOwnerRetained checks removal of one direct owner grant.
// Callers hold the mutation lock through the grant change.
func (a *RelationshipAdapter) EnsureEnvironmentOwnerRetained(ctx context.Context, principal Principal, environmentID uuid.UUID) error {
	active, err := a.hasEligiblePrincipal(ctx, []Principal{principal}, Principal{}, false, nil)
	if err != nil || !active {
		return err
	}
	return a.requireEnvironmentOwner(ctx, environmentID, principal, false)
}

// CheckEnvironmentOwnersAfterRemoval checks the live environments resolved by
// the caller from the affected owner relationships, under the mutation lock.
func (a *RelationshipAdapter) CheckEnvironmentOwnersAfterRemoval(ctx context.Context, principal Principal, environments []uuid.UUID) error {
	for _, environmentID := range environments {
		if err := a.requireEnvironmentOwner(ctx, environmentID, principal, true); err != nil {
			return err
		}
	}
	return nil
}

func (a *RelationshipAdapter) requireEnvironmentOwner(ctx context.Context, environmentID uuid.UUID, removed Principal, removeMemberships bool) error {
	object, err := Environment(environmentID).tupleValue()
	if err != nil {
		return err
	}
	candidates, err := a.listDirectPrincipals(ctx, RelationOwner, object, "")
	if err != nil {
		return err
	}
	_, err = a.hasEligiblePrincipal(ctx, candidates, removed, removeMemberships, ErrLastOwner)
	return err
}
