package authz

import (
	"context"
	"strings"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/tuple"

	"github.com/izenadns/izena/internal/db"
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
	if resource.Kind == ResourceItem {
		return a.walkGrants(ctx, filter, uuid.Nil, visit)
	}
	if resource.Kind == ResourceEnvironment {
		if err := a.walkGrants(ctx, filter, resource.EnvironmentID, visit); err != nil {
			return err
		}
	}
	filter.Object = "item:"
	return a.walkGrants(ctx, filter, resource.EnvironmentID, func(key *openfgav1.TupleKey, grant Relationship) {
		if resource.Kind == ResourceEnvironment || grant.Resource.Parent == resource.Parent {
			visit(key, grant)
		}
	})
}

// walkGrants reads persisted grants without evaluating
// effective access, so lifecycle cleanup can still discover stale grants.
func (a *RelationshipAdapter) walkGrants(ctx context.Context, filter storage.ReadFilter, environmentID uuid.UUID, visit func(*openfgav1.TupleKey, Relationship)) error {
	item := tuple.GetType(filter.Object) == string(ResourceItem)
	requestedParent := environmentID.String()
	return a.walkTuples(ctx, filter, func(key *openfgav1.TupleKey) error {
		role, scoped := strings.CutPrefix(key.GetRelation(), "item_")
		relation := Relation(role)
		if item != scoped || !IsEnvironmentRole(relation) || item && relation == RelationOwner {
			return ErrAuthorizationStore
		}
		resource := Environment(environmentID)
		if item {
			condition := key.GetCondition()
			fields := condition.GetContext().GetFields()
			environment := fields["grant_environment"].GetStringValue()
			parent, itemID := fields["grant_parent"].GetStringValue(), fields["grant_item"].GetStringValue()
			if condition.GetName() != "resource_scope" || environment == "" || parent == "" || itemID == "" {
				return ErrAuthorizationStore
			}
			if environmentID != uuid.Nil && environment != requestedParent {
				return nil
			}
			resource = Item(parseTupleID(environment), ResourceTarget{Parent: db.ParentRef{ID: parseTupleID(parent), Kind: fields["grant_kind"].GetStringValue()}, ItemID: itemID})
			if expected, err := resource.tupleValue(); err != nil || key.GetObject() != expected {
				return ErrAuthorizationStore
			}
		}
		principal, err := parsePrincipalTuple(key.GetUser())
		if err != nil {
			return ErrAuthorizationStore
		}
		visit(key, Relationship{Principal: principal, Relation: relation, Resource: resource})
		return nil
	})
}

// EnsureEnvironmentOwnerRetained checks removal of one direct owner grant.
// Callers hold the mutation lock through the grant change.
func (a *RelationshipAdapter) EnsureEnvironmentOwnerRetained(ctx context.Context, principal Principal, environmentID uuid.UUID) error {
	if principal.Kind == PrincipalGroup {
		return nil
	}
	active, err := a.activity.PrincipalEligibleForRetention(ctx, principal)
	if err != nil || !active {
		return dependencyError(err)
	}
	return a.requireEnvironmentOwner(ctx, environmentID, principal)
}

// CheckEnvironmentOwnersAfterRemoval checks the live environments resolved by
// the caller from the affected owner relationships, under the mutation lock.
func (a *RelationshipAdapter) CheckEnvironmentOwnersAfterRemoval(ctx context.Context, principal Principal, environments []uuid.UUID) error {
	for _, environmentID := range environments {
		if err := a.requireEnvironmentOwner(ctx, environmentID, principal); err != nil {
			return err
		}
	}
	return nil
}

func (a *RelationshipAdapter) requireEnvironmentOwner(ctx context.Context, environmentID uuid.UUID, removed Principal) error {
	object, err := Environment(environmentID).tupleValue()
	if err != nil {
		return err
	}
	candidates, err := a.listDirectPrincipals(ctx, RelationOwner, object, "")
	if err != nil {
		return err
	}
	return a.requireDirectSurvivor(ctx, candidates, removed, ErrLastOwner)
}
