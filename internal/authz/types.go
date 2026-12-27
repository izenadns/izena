package authz

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/izenadns/izena/internal/db"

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
	ErrWriteUnconfirmed   = errors.New("authorization write unconfirmed")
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
	ResourceTarget
}

// Relationship is a project-owned representation of a direct authorization
// tuple. It is used for membership lifecycle operations without exposing
// OpenFGA protobufs or storage types to application packages.
type Relationship struct {
	Principal Principal
	Relation  Relation
	Resource  Resource
}

// ResourceTarget identifies a specific resource under a verified parent.
// An item identifier is opaque and is unique only within one parent.
type ResourceTarget struct {
	Parent db.ParentRef
	ItemID string
}

func (target ResourceTarget) Valid() bool {
	return target.Parent.Valid() && ValidItemID(target.ItemID)
}

func CompareResourceTargets(left, right ResourceTarget) int {
	return cmp.Or(db.CompareParents(left.Parent, right.Parent), cmp.Compare(left.ItemID, right.ItemID))
}

func Environment(id uuid.UUID) Resource {
	return Resource{Kind: ResourceEnvironment, EnvironmentID: id}
}

// Parent binds a verified parent to its environment.
func Parent(environmentID uuid.UUID, parent db.ParentRef) Resource {
	return Resource{Kind: ResourceParent, EnvironmentID: environmentID, ResourceTarget: ResourceTarget{Parent: parent}}
}

func System() Resource {
	return Resource{Kind: ResourceSystem}
}

func Item(environmentID uuid.UUID, target ResourceTarget) Resource {
	return Resource{Kind: ResourceItem, EnvironmentID: environmentID, ResourceTarget: target}
}

func itemObject(environmentID uuid.UUID, target ResourceTarget) string {
	digest := sha256.Sum256([]byte(environmentID.String() + "\x00" + target.Parent.Kind + "\x00" + target.Parent.ID.String() + "\x00" + target.ItemID))
	return tuple.BuildObject(string(ResourceItem), hex.EncodeToString(digest[:]))
}

// ValidItemID checks the opaque identifier shared by grants and resource operations.
func ValidItemID(value string) bool {
	return value != "" && utf8.ValidString(value) && utf8.RuneCountInString(value) <= 255 &&
		strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\t\r\n")
}

func (p Principal) validRequestSubject() bool {
	return (p.Kind == PrincipalUser || p.Kind == PrincipalServiceAccount) && p.ID != uuid.Nil
}

// ValidGrantTarget accepts directory identities only. Credentials identify requests.
func (p Principal) ValidGrantTarget() bool {
	return p.CredentialID == uuid.Nil && (p.validRequestSubject() || p.Kind == PrincipalGroup && p.ID != uuid.Nil)
}

func (p Principal) tupleValue() (string, error) {
	if !p.ValidGrantTarget() {
		return "", ErrInvalidPrincipal
	}
	if p.Kind == PrincipalGroup {
		return tuple.FromUserParts(string(p.Kind), p.ID.String(), string(RelationMember)), nil
	}
	return tuple.BuildObject(string(p.Kind), p.ID.String()), nil
}

func (r Resource) tupleValue() (string, error) {
	switch r.Kind {
	case ResourceSystem:
		return systemObject, nil
	case ResourceEnvironment, ResourceParent:
		validScope := r.Kind == ResourceParent && r.Parent.Valid() || r.Kind == ResourceEnvironment && r.Parent == (db.ParentRef{})
		if r.EnvironmentID != uuid.Nil && r.ItemID == "" && validScope {
			return tuple.BuildObject(string(ResourceEnvironment), r.EnvironmentID.String()), nil
		}
	case ResourceItem:
		if r.EnvironmentID != uuid.Nil && r.Valid() {
			return itemObject(r.EnvironmentID, r.ResourceTarget), nil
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
	ResourceParent      ResourceKind = "parent"
	ResourceSystem      ResourceKind = "system"
	ResourceItem        ResourceKind = "item"
)

const (
	RelationMember   Relation = "member"
	RelationOwner    Relation = "owner"
	RelationAdmin    Relation = "admin"
	RelationOperator Relation = "operator"
	RelationViewer   Relation = "viewer"
)
