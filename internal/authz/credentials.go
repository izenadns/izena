package authz

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
)

type CredentialGrant struct {
	EnvironmentID string   `json:"environment_id"`
	ServerID      string   `json:"server_id,omitempty"`
	ZoneID        string   `json:"zone_id,omitempty"`
	Role          Relation `json:"role"`
}

var ErrInvalidCredentialGrant = errors.New("invalid credential grant")

// CredentialPrincipal maps an admitted bearer credential to its OpenFGA owner.
func CredentialPrincipal(token db.APITokenRecord) Principal {
	owner := ServiceAccount(token.ServiceAccountID.String())
	if token.UserID != uuid.Nil {
		owner = User(token.UserID.String())
	}
	owner.CredentialID = token.ID.String()
	return owner
}

type credentialScopeKey struct{}

type admittedCredential struct {
	principal Principal
	grants    []CredentialGrant
	read      bool
}

func DecodeCredentialGrants(data []byte) ([]CredentialGrant, error) {
	var grants []CredentialGrant
	if err := json.Unmarshal(data, &grants); err != nil || grants == nil {
		return nil, ErrAuthorizationStore
	}
	return grants, nil
}

func (a *RequestAuthorizer) admitCredential(ctx context.Context, principal Principal) (context.Context, error) {
	id, err := uuid.Parse(principal.CredentialID)
	if err != nil {
		return nil, ErrInvalidPrincipal
	}
	token, err := a.loadCredential(ctx, id)
	if errors.Is(err, db.ErrAPITokenNotFound) {
		return nil, ErrForbidden
	}
	if err != nil {
		return nil, ErrAuthorizationStore
	}
	if CredentialPrincipal(token) != principal {
		return nil, ErrForbidden
	}
	return withCredential(ctx, principal, token, false)
}

// WithReadCredential carries the active credential verified for this HTTP read.
func WithReadCredential(ctx context.Context, token db.APITokenRecord) (context.Context, Principal, error) {
	principal := CredentialPrincipal(token)
	ctx, err := withCredential(ctx, principal, token, true)
	return ctx, principal, err
}

func withCredential(ctx context.Context, principal Principal, token db.APITokenRecord, read bool) (context.Context, error) {
	var grants []CredentialGrant
	if principal.UsesPersonalCredential() {
		var err error
		grants, err = DecodeCredentialGrants(token.Grants)
		if err != nil {
			return nil, err
		}
	}
	return context.WithValue(ctx, credentialScopeKey{}, admittedCredential{principal: principal, grants: grants, read: read}), nil
}

// credentialGrants reads the scope admitted for this authorization or discovery operation.
func credentialGrants(ctx context.Context, principal Principal) ([]CredentialGrant, error) {
	if principal.CredentialID == "" {
		return nil, nil
	}
	scope, ok := ctx.Value(credentialScopeKey{}).(admittedCredential)
	if !ok || scope.principal != principal {
		return nil, ErrAuthorizationStore
	}
	return scope.grants, nil
}

// The ceiling matches a resource path and caps the role. OpenFGA separately
// decides whether the user currently has that role on the same path.
func credentialAllows(grants []CredentialGrant, role Relation, environmentID, serverID, zoneID string) bool {
	if len(grants) == 0 {
		return true
	}
	minimum := EnvironmentRoleRank(role)
	for _, grant := range grants {
		if minimum > 0 && EnvironmentRoleRank(grant.Role) >= minimum && grant.EnvironmentID == environmentID &&
			(grant.ServerID == "" || grant.ServerID == serverID) &&
			(grant.ZoneID == "" || grant.ZoneID == zoneID) {
			return true
		}
	}
	return false
}

// ValidateCredentialGrants checks a proposed ceiling against the owner's current access.
func (a *RelationshipAdapter) ValidateCredentialGrants(ctx context.Context, ownerID uuid.UUID, grants []CredentialGrant) error {
	if len(grants) > 100 {
		return ErrInvalidCredentialGrant
	}
	if len(grants) == 0 {
		return nil
	}
	owner := User(ownerID.String())
	user, err := owner.tupleValue()
	if err != nil {
		return err
	}
	seen := make(map[CredentialGrant]bool, len(grants))
	parents := make(map[string]string)
	queued := make(map[CredentialGrant]bool, len(grants))
	checks := make([]*openfgav1.BatchCheckItem, 0, len(grants))
	for _, grant := range grants {
		if id, err := uuid.Parse(grant.EnvironmentID); err != nil || id == uuid.Nil || id.String() != grant.EnvironmentID || seen[grant] {
			return ErrInvalidCredentialGrant
		}
		seen[grant] = true
		if EnvironmentRoleRank(grant.Role) == 0 {
			return ErrInvalidCredentialGrant
		}
		if grant.ServerID != "" || grant.ZoneID != "" {
			if id, err := uuid.Parse(grant.ServerID); err != nil || id == uuid.Nil || id.String() != grant.ServerID {
				return ErrInvalidCredentialGrant
			}
			environmentID, resolved := parents[grant.ServerID]
			if !resolved {
				var lookupErr error
				environmentID, lookupErr = a.serverEnvironment(ctx, grant.ServerID)
				if lookupErr != nil {
					return lookupErr
				}
				parents[grant.ServerID] = environmentID
			}
			if environmentID != grant.EnvironmentID {
				return ErrInvalidCredentialGrant
			}
		}
		target := ZoneTarget{ServerID: grant.ServerID, ZoneID: grant.ZoneID}
		if grant.ZoneID == "" {
			// Server-wide scopes inherit the environment role. The parent
			// above is still verified for every distinct server.
			grant.ServerID = ""
		} else if grant.Role == RelationOwner || !target.Valid() {
			return ErrInvalidCredentialGrant
		}
		if queued[grant] {
			continue
		}
		queued[grant] = true

		var check *openfgav1.BatchCheckItem
		if grant.ZoneID == "" {
			resource := Environment(grant.EnvironmentID)
			object := "environment:" + resource.ID
			check = &openfgav1.BatchCheckItem{
				TupleKey:         &openfgav1.CheckRequestTupleKey{User: user, Object: object},
				ContextualTuples: systemContext(resource, object),
			}
		} else {
			check, err = zoneCheckItem(owner, grant.EnvironmentID, target)
			if err != nil {
				return err
			}
		}
		check.TupleKey.Relation = string(grant.Role)
		check.CorrelationId = strconv.Itoa(len(checks))
		checks = append(checks, check)
	}
	allowed, err := a.allowedBatchChecks(ctx, checks)
	if err != nil {
		return err
	}
	if len(allowed) != len(checks) {
		return ErrForbidden
	}
	return nil
}
