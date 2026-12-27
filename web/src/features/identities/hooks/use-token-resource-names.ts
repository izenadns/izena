import { useQueries } from '@tanstack/react-query'
import { useMemo } from 'react'
import { grantCatalog } from '@/features/access/product-grants'
import { parentKey, targetKey } from '@/lib/resources'
import type { ResourceParent, ResourceTarget } from '@/lib/api/openapi.gen'
import type { PersonalToken } from '../api'

export function tokenParentKey(environmentId: string, parent: ResourceParent) {
  return `${environmentId}:${parentKey(parent)}`
}

export function tokenItemKey(environmentId: string, target: ResourceTarget) {
  return `${environmentId}:${targetKey(target)}`
}

export function useTokenResourceNames(grants: PersonalToken['grants']) {
  const reads = useMemo(() => {
    const { selection } = grantCatalog
    if (!selection) return []
    const queries = new Map<string, ReturnType<typeof selection.parentQuery>>()
    for (const grant of grants) {
      const { parent, environment_id: env, item_id } = grant
      if (!parent || parent.kind !== selection.kind) continue
      const parentId = tokenParentKey(env, parent)
      if (!queries.has(parentId))
        queries.set(parentId, selection.parentQuery(env, parent.id))
      if (item_id) {
        const itemId = tokenItemKey(env, { parent, item_id })
        if (!queries.has(itemId))
          queries.set(itemId, selection.itemQuery(env, parent.id, item_id))
      }
    }
    return [...queries]
  }, [grants])
  const result = useQueries({
    queries: reads.map(([, options]) => options),
    combine: (results) => ({
      names: results.map((query) => query.data?.name),
      isPending: results.some((query) => query.isPending),
    }),
  })
  const names = useMemo(
    () => new Map(reads.map(([key], index) => [key, result.names[index]])),
    [reads, result.names],
  )
  return { names, isPending: result.isPending }
}
