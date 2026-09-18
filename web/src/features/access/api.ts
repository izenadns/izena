import type * as api from '@/lib/api/openapi.gen'

export type EnvironmentGrant = api.EnvironmentGrant
export type GrantableIdentity = api.GrantableIdentity
export type EnvironmentGrantCreateRequest = api.EnvironmentGrantCreateRequest

export type PrincipalKind = EnvironmentGrantCreateRequest['principal_kind']
