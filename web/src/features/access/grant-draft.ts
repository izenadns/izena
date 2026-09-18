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
  const zoneTargets = grant?.zone_targets ?? []
  return {
    principal_kind: grant?.principal_kind ?? ('user' as PrincipalKind),
    principal_id: grant?.principal_id ?? '',
    role: grant?.role ?? ('viewer' as EnvironmentGrant['role']),
    scope: grant
      ? ('selected_zones' as const)
      : ('all_zones' as EnvironmentGrant['scope']),
    zone_targets: zoneTargets,
  }
}

export function validateGrantDraft(
  value: ReturnType<typeof grantDraft>,
): string | undefined {
  if (!value.principal_id) return 'Choose a principal.'
  if (value.scope === 'all_zones') return undefined
  if (value.role === 'owner') return 'Owners require all-zone access.'
  if (!value.zone_targets.length || value.zone_targets.length > 100)
    return 'Select between 1 and 100 server/zone pairs.'
  return undefined
}

export function grantPayload(value: ReturnType<typeof grantDraft>) {
  return {
    role: value.role,
    scope: value.scope,
    ...(value.scope === 'selected_zones'
      ? {
          zone_targets: value.zone_targets.map(({ server_id, zone_id }) => ({
            server_id,
            zone_id,
          })),
        }
      : {}),
  }
}
