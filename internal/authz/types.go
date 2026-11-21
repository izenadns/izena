package authz

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

type PrincipalKind string

type ResourceKind string

type Relation string

var membershipRelations = []Relation{RelationOwner, RelationAdmin, RelationOperator, RelationViewer}

// EnvironmentRoleRank is the strength of an environment role, or zero for a
// value outside the role hierarchy.
func EnvironmentRoleRank(role Relation) int {
	index := slices.Index(membershipRelations, role)
	if index < 0 {
		return 0
	}
	return len(membershipRelations) - index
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
	ID   string
	// CredentialID identifies the Dex-validated credential carried by this request.
	CredentialID string
}

func (p Principal) Identity() Principal {
	p.CredentialID = ""
	return p
}

func (p Principal) UsesPersonalCredential() bool {
	return p.Kind == PrincipalUser && p.CredentialID != ""
}

func User(id string) Principal {
	return Principal{Kind: PrincipalUser, ID: id}
}

func ServiceAccount(id string) Principal {
	return Principal{Kind: PrincipalServiceAccount, ID: id}
}

// Group identifies a directory group. Group grants are represented in
// OpenFGA as the group's member userset (group:<id>#member), while the
// project-owned principal keeps the group identity explicit for API and audit
// boundaries.
func Group(id string) Principal {
	return Principal{Kind: PrincipalGroup, ID: id}
}

type Resource struct {
	Kind ResourceKind
	ID   string
}

// Relationship is a project-owned representation of a direct authorization
// tuple. It is used for membership lifecycle operations without exposing
// OpenFGA protobufs or storage types to application packages.
type Relationship struct {
	Principal Principal
	Relation  Relation
	Resource  Resource
	// Scoped grants identify their environment and server, with ZoneID set
	// only for an exact zone. Environment memberships keep these fields empty.
	EnvironmentID string
	ServerID      string
	ZoneID        string
}

// ZoneTarget identifies live DNS provider state without copying its contents.
// A zone identifier is opaque and is unique only within one connection.
type ZoneTarget struct {
	ServerID string
	ZoneID   string
}

// ServerRegistration gives a connection UUID its environment in OpenFGA.
type ServerRegistration struct {
	EnvironmentID string
	ServerID      string
}

func (target ZoneTarget) Valid() bool {
	return validIdentifier(target.ServerID) && ValidZoneID(target.ZoneID)
}

func CompareZoneTargets(left, right ZoneTarget) int {
	if order := strings.Compare(left.ServerID, right.ServerID); order != 0 {
		return order
	}
	return strings.Compare(left.ZoneID, right.ZoneID)
}

func Environment(id string) Resource {
	return Resource{Kind: ResourceEnvironment, ID: id}
}

func Server(id string) Resource {
	return Resource{Kind: ResourceServer, ID: id}
}

func System(id string) Resource {
	return Resource{Kind: ResourceSystem, ID: id}
}

// Zone returns the bounded OpenFGA resource for one opaque PowerDNS zone.
// PowerDNS identifiers are intentionally not used as OpenFGA object IDs: the
// latter have a bounded length while a zone ID is an external opaque value.
func Zone(environmentID string, target ZoneTarget) Resource {
	return Resource{Kind: ResourceZone, ID: zoneObjectID(environmentID, target)}
}

func zoneObjectID(environmentID string, target ZoneTarget) string {
	digest := sha256.Sum256([]byte(environmentID + "\x00" + target.ServerID + "\x00" + target.ZoneID))
	return hex.EncodeToString(digest[:])
}

// ValidZoneID checks the opaque identifier shared by grants and DNS operations.
func ValidZoneID(value string) bool {
	if value == "" || !utf8.ValidString(value) || utf8.RuneCountInString(value) > 255 || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\t\r\n") {
		return false
	}
	return true
}

func (p Principal) tupleValue() (string, error) {
	if p.CredentialID != "" && (p.Kind == PrincipalGroup || !validIdentifier(p.CredentialID)) {
		return "", ErrInvalidPrincipal
	}
	if p.Kind != PrincipalUser && p.Kind != PrincipalGroup && p.Kind != PrincipalServiceAccount || !validIdentifier(p.ID) {
		return "", ErrInvalidPrincipal
	}
	if p.Kind == PrincipalGroup {
		return string(p.Kind) + ":" + p.ID + "#member", nil
	}
	return string(p.Kind) + ":" + p.ID, nil
}

func (r Resource) tupleValue() (string, error) {
	if r.Kind != ResourceSystem && r.Kind != ResourceEnvironment && r.Kind != ResourceServer && r.Kind != ResourceZone || !validIdentifier(r.ID) {
		return "", ErrInvalidResource
	}
	return string(r.Kind) + ":" + r.ID, nil
}

func validIdentifier(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '.' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func validRelation(relation Relation, resource Resource, operation string) bool {
	if resource.Kind == ResourceSystem {
		return relation == RelationAdmin
	}
	if resource.Kind == ResourceZone {
		return false
	}
	return EnvironmentRoleRank(relation) > 0 && (operation == "check" || resource.Kind == ResourceEnvironment)
}

func (p Principal) String() string {
	return fmt.Sprintf("%s:%s", p.Kind, p.ID)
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
