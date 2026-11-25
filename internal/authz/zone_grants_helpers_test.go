package authz

import (
	"context"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
)

func (a *RelationshipAdapter) readDirectZoneRelationships(ctx context.Context, environmentID uuid.UUID, user string) ([]Relationship, error) {
	var relationships []Relationship
	err := a.walkGrants(ctx, storage.ReadFilter{Object: "zone:", User: user}, environmentID, func(_ *openfgav1.TupleKey, grant Relationship) {
		relationships = append(relationships, grant)
	})
	return relationships, err
}
