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
}

// auditPolicyForOperation returns the policy for one public API operation.
func auditPolicyForOperation(operation string) (auditMutationPolicy, bool) {
	policy, ok := mutationPolicies[operation]
	if !ok {
		policy, ok = resources.mutations[operation]
	}
	return policy, ok
}
