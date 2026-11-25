package authz

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/openfga/openfga/pkg/tuple"
)

type PrincipalKind string

type ResourceKind string

type Relation string

var membershipRelations = []Relation{RelationOwner, RelationAdmin, RelationOperator, RelationViewer}

func IsEnvironmentRole(role Relation) bool {
	return slices.Contains(membershipRelations, role)
}

var (
	ErrInvalidPrincipal   = errors.New("invalid authorization principal")
	ErrInvalidResource    = errors.New("invalid authorization resource")
	ErrInvalidRelation    = errors.New("invalid authorization relation")
	ErrAuthorizationStore = errors.New("authorization store unavailable")
	ErrLastGlobalAdmin    = errors.New("authorization must retain a global administrator")
	ErrLastOwner          = errors.New("environment must retain an owner")
)

type Principal struct {
	Kind PrincipalKind
	ID   uuid.UUID
	// CredentialID identifies the Dex-validated credential carried by this request.
	CredentialID uuid.UUID
}

func (p Principal) Identity() Principal {
	p.CredentialID = uuid.Nil
	return p
}

func (p Principal) UsesPersonalCredential() bool {
	return p.Kind == PrincipalUser && p.CredentialID != uuid.Nil
}

func User(id uuid.UUID) Principal {
	return Principal{Kind: PrincipalUser, ID: id}
}

func ServiceAccount(id uuid.UUID) Principal {
	return Principal{Kind: PrincipalServiceAccount, ID: id}
}

// Group identifies a directory group. Group grants are represented in
// OpenFGA as the group's member userset (group:<id>#member), while the
// project-owned principal keeps the group identity explicit for API and audit
// boundaries.
func Group(id uuid.UUID) Principal {
	return Principal{Kind: PrincipalGroup, ID: id}
}

type Resource struct {
	Kind          ResourceKind
	EnvironmentID uuid.UUID
	ZoneTarget
}

// Relationship is a project-owned representation of a direct authorization
// tuple. It is used for membership lifecycle operations without exposing
// OpenFGA protobufs or storage types to application packages.
type Relationship struct {
	Principal Principal
	Relation  Relation
	Resource  Resource
}

// ZoneTarget identifies live DNS provider state without copying its contents.
// A zone identifier is opaque and is unique only within one connection.
type ZoneTarget struct {
	ServerID uuid.UUID
	ZoneID   string
}

func (target ZoneTarget) Valid() bool {
	return target.ServerID != uuid.Nil && ValidZoneID(target.ZoneID)
}

func CompareZoneTargets(left, right ZoneTarget) int {
	return cmp.Or(bytes.Compare(left.ServerID[:], right.ServerID[:]), cmp.Compare(left.ZoneID, right.ZoneID))
}

func Environment(id uuid.UUID) Resource {
	return Resource{Kind: ResourceEnvironment, EnvironmentID: id}
}

// Server takes its parent from the application's verified server registration.
func Server(environmentID, id uuid.UUID) Resource {
	return Resource{Kind: ResourceServer, EnvironmentID: environmentID, ZoneTarget: ZoneTarget{ServerID: id}}
}

func System() Resource {
	return Resource{Kind: ResourceSystem}
}

func Zone(environmentID uuid.UUID, target ZoneTarget) Resource {
	return Resource{Kind: ResourceZone, EnvironmentID: environmentID, ZoneTarget: target}
}

func zoneObject(environmentID uuid.UUID, target ZoneTarget) string {
	digest := sha256.Sum256([]byte(environmentID.String() + "\x00" + target.ServerID.String() + "\x00" + target.ZoneID))
	return tuple.BuildObject(string(ResourceZone), hex.EncodeToString(digest[:]))
}

// ValidZoneID checks the opaque identifier shared by grants and DNS operations.
func ValidZoneID(value string) bool {
	return value != "" && utf8.ValidString(value) && utf8.RuneCountInString(value) <= 255 &&
		strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\t\r\n")
}

func (p Principal) validRequestSubject() bool {
	return (p.Kind == PrincipalUser || p.Kind == PrincipalServiceAccount) && p.ID != uuid.Nil
}

func (p Principal) tupleValue() (string, error) {
	switch {
	case p.validRequestSubject():
		return tuple.BuildObject(string(p.Kind), p.ID.String()), nil
	case p.Kind == PrincipalGroup && p.CredentialID == uuid.Nil && p.ID != uuid.Nil:
		return tuple.FromUserParts(string(p.Kind), p.ID.String(), string(RelationMember)), nil
	}
	return "", ErrInvalidPrincipal
}

func (r Resource) tupleValue() (string, error) {
	switch r.Kind {
	case ResourceSystem:
		return systemObject, nil
	case ResourceEnvironment, ResourceServer:
		hasServer := r.ServerID != uuid.Nil
		if r.EnvironmentID != uuid.Nil && r.ZoneID == "" && hasServer == (r.Kind == ResourceServer) {
			return tuple.BuildObject(string(ResourceEnvironment), r.EnvironmentID.String()), nil
		}
	case ResourceZone:
		if r.EnvironmentID != uuid.Nil && r.Valid() {
			return zoneObject(r.EnvironmentID, r.ZoneTarget), nil
		}
	}
	return "", ErrInvalidResource
}

func parseTupleID(value string) uuid.UUID {
	id, err := uuid.Parse(value)
	if err != nil || id.String() != value {
		return uuid.Nil
	}
	return id
}

const (
	PrincipalUser           PrincipalKind = "user"
	PrincipalGroup          PrincipalKind = "group"
	PrincipalServiceAccount PrincipalKind = "service_account"
	// PrincipalSystem identifies in-process maintenance actors for audit
	// attribution. It is intentionally not a valid OpenFGA tuple principal.
	PrincipalSystem PrincipalKind = "system"
)

const (
	systemObject                     = "system:global"
	ResourceEnvironment ResourceKind = "environment"
	ResourceServer      ResourceKind = "server"
	ResourceSystem      ResourceKind = "system"
	ResourceZone        ResourceKind = "zone"
)

const (
	RelationMember   Relation = "member"
	RelationOwner    Relation = "owner"
	RelationAdmin    Relation = "admin"
	RelationOperator Relation = "operator"
	RelationViewer   Relation = "viewer"
)
