package authz

import (
	"context"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/tuple"
	"google.golang.org/protobuf/types/known/structpb"
)

func itemPathContext(prefix string, environmentID uuid.UUID, target ResourceTarget) *structpb.Struct {
	return &structpb.Struct{Fields: map[string]*structpb.Value{
		prefix + "environment": structpb.NewStringValue(environmentID.String()),
		prefix + "kind":        structpb.NewStringValue(target.Parent.Kind),
		prefix + "parent":      structpb.NewStringValue(target.Parent.ID.String()),
		prefix + "item":        structpb.NewStringValue(target.ItemID),
	}}
}

func (a *RelationshipAdapter) collectOwnerItems(ctx context.Context, principal Principal, environmentID uuid.UUID, user string, candidates map[Resource]struct{}) error {
	subjects := []string{user}
	if principal.Kind == PrincipalUser {
		groups, err := a.listObjects(ctx, user, "group", RelationMember)
		if err != nil {
			return err
		}
		for _, groupID := range groups {
			subjects = append(subjects, tuple.FromUserParts(string(PrincipalGroup), groupID.String(), string(RelationMember)))
		}
	}
	for _, subject := range subjects {
		if err := a.walkGrants(ctx, storage.ReadFilter{Object: "item:", User: subject}, environmentID, func(_ *openfgav1.TupleKey, grant Relationship) {
			candidates[grant.Resource] = struct{}{}
		}); err != nil {
			return err
		}
	}
	return nil
}
