import type { RRset } from './api'
import { rrsetOwnerDisplay } from './rrset-owner-display'
import { rrTypeOrder } from './record-types'

const rrTypeSortOrder = new Map<string, number>(
  rrTypeOrder.map((type, index) => [type, index]),
)

export function compareRRTypes(left: string, right: string): number {
  const normalizedLeft = left.toUpperCase()
  const normalizedRight = right.toUpperCase()
  const leftOrder = rrTypeSortOrder.get(normalizedLeft)
  const rightOrder = rrTypeSortOrder.get(normalizedRight)

  if (leftOrder !== undefined && rightOrder !== undefined)
    return leftOrder - rightOrder
  if (leftOrder !== undefined) return -1
  if (rightOrder !== undefined) return 1
  return normalizedLeft.localeCompare(normalizedRight)
}

export function compareRRsetOwners(
  left: string,
  right: string,
  zoneName: string,
): number {
  const leftOwner = rrsetOwnerDisplay(left, zoneName).name
  const rightOwner = rrsetOwnerDisplay(right, zoneName).name

  if (leftOwner === '@' || rightOwner === '@') {
    return leftOwner === rightOwner ? 0 : leftOwner === '@' ? -1 : 1
  }

  return leftOwner.localeCompare(rightOwner, undefined, {
    sensitivity: 'base',
  })
}

export function compareRRsetsInCanonicalOrder(
  left: Pick<RRset, 'name' | 'type'>,
  right: Pick<RRset, 'name' | 'type'>,
  zoneName: string,
): number {
  return (
    compareRRsetOwners(left.name, right.name, zoneName) ||
    compareRRTypes(left.type, right.type)
  )
}
