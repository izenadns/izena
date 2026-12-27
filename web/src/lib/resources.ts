import type { ResourceParent, ResourceTarget } from './api/openapi.gen'

export function parentKey(parent: ResourceParent): string {
  return `${parent.kind}:${parent.id}`
}

export function targetKey(target: ResourceTarget): string {
  return JSON.stringify([target.parent.kind, target.parent.id, target.item_id])
}

export function targetFromKey(value: string): ResourceTarget {
  const [kind, id, item_id] = JSON.parse(value) as [string, string, string]
  return { parent: { kind, id }, item_id }
}
