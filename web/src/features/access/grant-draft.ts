import type { EnvironmentGrant, PrincipalKind } from './api'

const roles = [
  { value: 'owner', label: 'Owner' },
  { value: 'admin', label: 'Admin' },
  { value: 'operator', label: 'Operator' },
  { value: 'viewer', label: 'Viewer' },
] as const
const nonOwnerRoles = roles.filter(({ value }) => value !== 'owner')

export function grantRoleOptions(canManageOwners: boolean) {
  return canManageOwners ? roles : nonOwnerRoles
}

export const kindLabels: Record<PrincipalKind, string> = {
  user: 'User',
  group: 'Group',
  service_account: 'Service account',
}

export function grantDraft(grant?: EnvironmentGrant) {
  return {
    principal_kind: grant?.principal_kind ?? ('user' as PrincipalKind),
    principal_id: grant?.principal_id ?? '',
    role: grant?.role ?? ('viewer' as EnvironmentGrant['role']),
    scope: grant
      ? ('selected_items' as const)
      : ('environment' as EnvironmentGrant['scope']),
    targets: grant?.targets ?? [],
  }
}

export function validateGrantDraft(
  value: ReturnType<typeof grantDraft>,
): string | undefined {
  if (!value.principal_id) return 'Choose a principal.'
  if (value.scope === 'environment') return undefined
  if (value.role === 'owner') return 'Owners require environment-wide access.'
  if (!value.targets.length || value.targets.length > 100)
    return 'Select between 1 and 100 items.'
  return undefined
}

export function grantPayload(value: ReturnType<typeof grantDraft>) {
  return {
    role: value.role,
    scope: value.scope,
    ...(value.scope === 'selected_items'
      ? {
          targets: value.targets,
        }
      : {}),
  }
}
