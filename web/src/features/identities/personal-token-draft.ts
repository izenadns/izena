import {
  type PersonalToken,
  type PersonalTokenRequest,
} from '@/features/identities/api'
import type { ResourceParent, ResourceTarget } from '@/lib/api/openapi.gen'

export function tokenGrantKey(grant: PersonalToken['grants'][number]) {
  return JSON.stringify([
    grant.environment_id,
    grant.role,
    grant.parent?.kind,
    grant.parent?.id,
    grant.item_id,
  ])
}

export type TokenGrantDraft = {
  key: string
  environmentId: string
  role: PersonalTokenRequest['grants'][number]['role']
  scope: 'environment' | 'parents' | 'items'
  selectedParents: ResourceParent[]
  selectedTargets: ResourceTarget[]
}

export function newGrantDraft(): TokenGrantDraft {
  return {
    key: crypto.randomUUID(),
    environmentId: '',
    role: 'viewer',
    scope: 'environment',
    selectedParents: [],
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
    const scope = grant.item_id
      ? 'items'
      : grant.parent
        ? 'parents'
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
    if (scope === 'parents' && grant.parent) {
      draft.selectedParents.push(grant.parent)
    } else if (grant.parent && grant.item_id) {
      draft.selectedTargets.push({
        parent: grant.parent,
        item_id: grant.item_id,
      })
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
      : grant.scope === 'parents'
        ? grant.selectedParents.map((parent) => ({
            environment_id: grant.environmentId,
            role: grant.role,
            parent,
          }))
        : grant.selectedTargets.map((selected) => ({
            environment_id: grant.environmentId,
            role: grant.role,
            ...selected,
          })),
  )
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
        (grant.scope === 'parents' && !grant.selectedParents.length) ||
        (grant.scope === 'items' && !grant.selectedTargets.length),
    )
  ) {
    return 'Choose an environment and complete each permission grant.'
  }
  const grants = personalTokenGrants(false, value.grants)
  if (grants.length > 100) return 'Choose no more than 100 permissions.'
  const seen = new Set<string>()
  for (const grant of grants) {
    const key = tokenGrantKey(grant)
    if (seen.has(key)) return 'Remove duplicate permission grants.'
    seen.add(key)
  }
  return undefined
}
