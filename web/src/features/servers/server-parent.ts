import type { ResourceParent } from '@/lib/api/openapi.gen'

export const serverKind = 'dns.server'

export function serverParent(id: string): ResourceParent {
  return { kind: serverKind, id }
}
