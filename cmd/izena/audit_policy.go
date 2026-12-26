package main

import "github.com/izenadns/izena/internal/audit"

// auditMutationPolicy describes how an unsafe operation is audited.
// Transactional operations mutate application state under the shared
// mutation lock. Operations that cross a dependency boundary use standalone
// auditing because a database rollback cannot undo an external change.
type auditMutationPolicy struct {
	Action              audit.Action
	ResourceType        string
	ResourceIDParameter string
	DomainOwned         bool
	Transactional       bool
}

var mutationPolicies = map[string]auditMutationPolicy{
	"createEnvironment":                {Action: audit.ActionEnvironmentCreate, ResourceType: "environment"},
	"updateEnvironment":                {Action: audit.ActionEnvironmentUpdate, ResourceType: "environment", ResourceIDParameter: "environment_id", Transactional: true},
	"deleteEnvironment":                {Action: audit.ActionEnvironmentDelete, ResourceType: "environment", ResourceIDParameter: "environment_id"},
	"createUser":                       {Action: audit.ActionUserCreate, ResourceType: "user"},
	"updateUser":                       {Action: audit.ActionUserUpdate, ResourceType: "user", ResourceIDParameter: "user_id"},
	"resetUserPassword":                {Action: audit.ActionUserResetPassword, ResourceType: "user", ResourceIDParameter: "user_id"},
	"disableUser":                      {Action: audit.ActionUserDisable, ResourceType: "user", ResourceIDParameter: "user_id"},
	"enableUser":                       {Action: audit.ActionUserEnable, ResourceType: "user", ResourceIDParameter: "user_id"},
	"deleteUser":                       {Action: audit.ActionUserDelete, ResourceType: "user", ResourceIDParameter: "user_id"},
	"changeMyPassword":                 {Action: audit.ActionPasswordChange, ResourceType: "user"},
	"createGlobalServiceAccount":       {Action: audit.ActionGlobalServiceAccountCreate, ResourceType: "service_account"},
	"updateGlobalServiceAccount":       {Action: audit.ActionGlobalServiceAccountUpdate, ResourceType: "service_account", ResourceIDParameter: "service_account_id", Transactional: true},
	"enableGlobalServiceAccount":       {Action: audit.ActionGlobalServiceAccountEnable, ResourceType: "service_account", ResourceIDParameter: "service_account_id", Transactional: true},
	"disableGlobalServiceAccount":      {Action: audit.ActionGlobalServiceAccountDisable, ResourceType: "service_account", ResourceIDParameter: "service_account_id"},
	"deleteGlobalServiceAccount":       {Action: audit.ActionGlobalServiceAccountDelete, ResourceType: "service_account", ResourceIDParameter: "service_account_id"},
	"createGroup":                      {Action: audit.ActionGroupCreate, ResourceType: "group"},
	"updateGroup":                      {Action: audit.ActionGroupUpdate, ResourceType: "group", ResourceIDParameter: "group_id", Transactional: true},
	"deleteGroup":                      {Action: audit.ActionGroupDelete, ResourceType: "group", ResourceIDParameter: "group_id"},
	"replaceGroupMembers":              {Action: audit.ActionGroupMembersReplace, ResourceType: "group", ResourceIDParameter: "group_id"},
	"grantGlobalAdministrator":         {Action: audit.ActionGlobalAdminGrant, ResourceType: "global_administrator", ResourceIDParameter: "principal_id"},
	"revokeGlobalAdministrator":        {Action: audit.ActionGlobalAdminRevoke, ResourceType: "global_administrator", ResourceIDParameter: "principal_id"},
	"createEnvironmentGrant":           {Action: audit.ActionEnvironmentGrantCreate, ResourceType: "grant"},
	"updateEnvironmentGrant":           {Action: audit.ActionEnvironmentGrantUpdate, ResourceType: "grant", ResourceIDParameter: "principal_id"},
	"deleteEnvironmentGrant":           {Action: audit.ActionEnvironmentGrantDelete, ResourceType: "grant", ResourceIDParameter: "principal_id"},
	"createGlobalServiceAccountToken":  {Action: audit.ActionTokenCreate, ResourceType: "service_account_token", ResourceIDParameter: "service_account_id"},
	"deleteGlobalServiceAccountToken":  {Action: audit.ActionTokenDelete, ResourceType: "service_account_token", ResourceIDParameter: "token_id"},
	"disableGlobalServiceAccountToken": {Action: audit.ActionTokenDisable, ResourceType: "service_account_token", ResourceIDParameter: "token_id"},
	"enableGlobalServiceAccountToken":  {Action: audit.ActionTokenEnable, ResourceType: "service_account_token", ResourceIDParameter: "token_id"},
	"createPersonalToken":              {Action: audit.ActionPersonalTokenCreate, ResourceType: "personal_token"},
	"replacePersonalTokenGrants":       {Action: audit.ActionPersonalTokenGrantsReplace, ResourceType: "personal_token", ResourceIDParameter: "token_id"},
	"deletePersonalToken":              {Action: audit.ActionPersonalTokenDelete, ResourceType: "personal_token", ResourceIDParameter: "token_id"},
	"disablePersonalToken":             {Action: audit.ActionPersonalTokenDisable, ResourceType: "personal_token", ResourceIDParameter: "token_id"},
	"enablePersonalToken":              {Action: audit.ActionPersonalTokenEnable, ResourceType: "personal_token", ResourceIDParameter: "token_id"},
	"attachServerMember":               {Action: audit.ActionServerUpdate, ResourceType: "server", ResourceIDParameter: "server_id", DomainOwned: true},
	"updateServerMember":               {Action: audit.ActionServerUpdate, ResourceType: "server", ResourceIDParameter: "server_id", DomainOwned: true},
	"removeServerMember":               {Action: audit.ActionServerUpdate, ResourceType: "server", ResourceIDParameter: "server_id", Transactional: true},
	"replaceTransferListeners":         {Action: audit.ActionServerUpdate, ResourceType: "server", ResourceIDParameter: "server_id", Transactional: true},
	"setStorageConfirmation":           {Action: audit.ActionServerUpdate, ResourceType: "server", ResourceIDParameter: "server_id", DomainOwned: true},
	"createServer":                     {Action: audit.ActionServerCreate, ResourceType: "server"},
	"updateServer":                     {Action: audit.ActionServerUpdate, ResourceType: "server", ResourceIDParameter: "server_id", Transactional: true},
	"testServer":                       {Action: audit.ActionServerTest, ResourceType: "server", ResourceIDParameter: "server_id"},
	"deleteServer":                     {Action: audit.ActionServerDetach, ResourceType: "server", ResourceIDParameter: "server_id"},
	"createZone":                       {Action: audit.ActionZoneCreate, ResourceType: "zone", DomainOwned: true},
	"updateZone":                       {Action: audit.ActionZoneUpdate, ResourceType: "zone", ResourceIDParameter: "zone_id", DomainOwned: true},
	"patchZoneSettings":                {Action: audit.ActionZoneUpdate, ResourceType: "zone", ResourceIDParameter: "zone_id", DomainOwned: true},
	"deleteZone":                       {Action: audit.ActionZoneDelete, ResourceType: "zone", ResourceIDParameter: "zone_id", DomainOwned: true},
	"createRecord":                     {Action: audit.ActionRecordCreate, ResourceType: "record", DomainOwned: true},
	"updateRecord":                     {Action: audit.ActionRecordUpdate, ResourceType: "record", ResourceIDParameter: "record_id", DomainOwned: true},
	"deleteRecord":                     {Action: audit.ActionRecordDelete, ResourceType: "record", ResourceIDParameter: "record_id", DomainOwned: true},
	"patchRRsetMembers":                {Action: audit.ActionRRsetReplace, ResourceType: "rrset", DomainOwned: true},
	"replaceRRset":                     {Action: audit.ActionRRsetReplace, ResourceType: "rrset", DomainOwned: true},
	"deleteRRset":                      {Action: audit.ActionRRsetDelete, ResourceType: "rrset", DomainOwned: true},
	"updateDNSSEC":                     {Action: audit.ActionDNSSECUpdate, ResourceType: "dnssec", ResourceIDParameter: "zone_id", DomainOwned: true},
	"rectifyZone":                      {Action: audit.ActionZoneRectify, ResourceType: "zone", ResourceIDParameter: "zone_id", DomainOwned: true},
	"notifyZone":                       {Action: audit.ActionZoneNotify, ResourceType: "zone", ResourceIDParameter: "zone_id", DomainOwned: true},
	"axfrZone":                         {Action: audit.ActionZoneAXFR, ResourceType: "zone", ResourceIDParameter: "zone_id", DomainOwned: true},
}

// auditPolicyForOperation returns the policy for one public API operation.
func auditPolicyForOperation(operation string) (auditMutationPolicy, bool) {
	policy, ok := mutationPolicies[operation]
	return policy, ok
}
