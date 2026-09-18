import {
  type PersonalToken,
  type PersonalTokenRequest,
} from '@/features/identities/api'
import {
  zoneChoiceTarget,
  zoneChoiceValue,
} from '@/features/zones/zone-choice-options'

export type TokenGrantDraft = {
  key: string
  environmentId: string
  role: PersonalTokenRequest['grants'][number]['role']
  scope: 'environment' | 'servers' | 'zones'
  selectedServers: string[]
  selectedTargets: string[]
}

export function newGrantDraft(): TokenGrantDraft {
  return {
    key: crypto.randomUUID(),
    environmentId: '',
    role: 'viewer',
    scope: 'environment',
    selectedServers: [],
    selectedTargets: [],
  }
}

export function grantDraftsFromToken(token: PersonalToken): {
  allAccess: boolean
  grants: TokenGrantDraft[]
} {
  if (token.grants.length === 0) return { allAccess: true, grants: [] }
  const grants: TokenGrantDraft[] = []
  const grouped = new Map<string, TokenGrantDraft>()
  for (const grant of token.grants) {
    const scope = grant.zone_id
      ? 'zones'
      : grant.server_id
        ? 'servers'
        : 'environment'
    const key = JSON.stringify([grant.environment_id, grant.role, scope])
    let draft = scope === 'environment' ? undefined : grouped.get(key)
    if (!draft) {
      draft = {
        ...newGrantDraft(),
        environmentId: grant.environment_id,
        role: grant.role,
        scope,
      }
      grants.push(draft)
      if (scope !== 'environment') grouped.set(key, draft)
    }
    if (scope === 'servers' && grant.server_id) {
      draft.selectedServers.push(grant.server_id)
    } else if (grant.server_id && grant.zone_id) {
      draft.selectedTargets.push(
        zoneChoiceValue({ server_id: grant.server_id, zone_id: grant.zone_id }),
      )
    }
  }
  return { allAccess: false, grants }
}

export function personalTokenGrants(
  allAccess: boolean,
  drafts: TokenGrantDraft[],
): PersonalTokenRequest['grants'] {
  if (allAccess) return []
  return drafts.flatMap((grant) =>
    grant.scope === 'environment'
      ? [{ environment_id: grant.environmentId, role: grant.role }]
      : grant.scope === 'servers'
        ? grant.selectedServers.map((server_id) => ({
            environment_id: grant.environmentId,
            role: grant.role,
            server_id,
          }))
        : grant.selectedTargets.map((selected) => ({
            environment_id: grant.environmentId,
            role: grant.role,
            ...zoneChoiceTarget(selected),
          })),
  )
}

export function validatePersonalTokenDraft(value: {
  name: string
  allAccess: boolean
  grants: TokenGrantDraft[]
}): string | undefined {
  if (!value.name.trim()) return 'Enter a token name.'
  return validateTokenPermissions(value)
}

export function validateTokenPermissions(value: {
  allAccess: boolean
  grants: TokenGrantDraft[]
}): string | undefined {
  if (value.allAccess) return undefined
  if (!value.grants.length)
    return 'Add a permission grant or choose all current access.'
  if (
    value.grants.some(
      (grant) =>
        !grant.environmentId ||
        (grant.scope === 'servers' && !grant.selectedServers.length) ||
        (grant.scope === 'zones' && !grant.selectedTargets.length),
    )
  ) {
    return 'Choose an environment and complete each permission grant.'
  }
  const grants = personalTokenGrants(false, value.grants)
  if (grants.length > 100) return 'Choose no more than 100 permissions.'
  const seen = new Set<string>()
  for (const grant of grants) {
    const key = JSON.stringify([
      grant.environment_id,
      grant.role,
      grant.server_id ?? '',
      grant.zone_id ?? '',
    ])
    if (seen.has(key)) return 'Remove duplicate permission grants.'
    seen.add(key)
  }
  return undefined
}
