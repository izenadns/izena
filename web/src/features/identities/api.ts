import * as api from '@/lib/api/openapi.gen'

export type Group = api.Group
export type DirectoryGroupProvider = api.DirectoryGroupProvider

export type GlobalServiceAccount = api.GlobalServiceAccount

export function identityDetailsPatch(
  name: string | undefined,
  description: string | undefined,
) {
  if (name === undefined)
    return description === undefined ? undefined : { description }
  return description === undefined ? { name } : { name, description }
}

type APIToken = api.APIToken

type APITokenCreation = api.APITokenCreation

export type OneTimeCredential = Pick<
  APITokenCreation,
  'id' | 'token' | 'client_id' | 'client_secret' | 'token_endpoint'
>

export type GlobalAdministrator = api.GlobalAdministrator

export interface IdentityListOptions {
  search?: string
  limit?: number
  offset?: number
}

export async function setGlobalServiceAccountStatus(
  serviceAccountId: string,
  enabled: boolean,
): Promise<GlobalServiceAccount> {
  return (
    enabled ? api.enableGlobalServiceAccount : api.disableGlobalServiceAccount
  )(serviceAccountId)
}

export async function setGlobalServiceAccountTokenStatus(
  serviceAccountId: string,
  tokenId: string,
  enabled: boolean,
): Promise<APIToken> {
  return (
    enabled
      ? api.enableGlobalServiceAccountToken
      : api.disableGlobalServiceAccountToken
  )(serviceAccountId, tokenId)
}

export type PersonalToken = api.PersonalToken

export type PersonalTokenRequest = api.CreatePersonalTokenBody

export async function setPersonalTokenStatus(
  tokenId: string,
  enabled: boolean,
): Promise<PersonalToken> {
  return (enabled ? api.enablePersonalToken : api.disablePersonalToken)(tokenId)
}
