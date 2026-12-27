import { retainSelectedOptions } from '@/components/forms/retain-selected-options'

import { targetFromKey, targetKey } from '@/lib/resources'
import { serverParent } from '@/features/servers/server-parent'

/** Keep selected server/zone pairs identifiable when discovery is incomplete. */
export function zoneChoiceOptions(
  zones: readonly {
    server_id: string
    server_name: string
    zone: { id: string; name: string }
  }[],
  selected: readonly string[],
  servers: readonly { id: string; name: string }[] = [],
) {
  const options = zones.map((item) => ({
    value: targetKey({
      parent: serverParent(item.server_id),
      item_id: item.zone.id,
    }),
    label: item.zone.name,
    group: item.server_name,
  }))
  return retainSelectedOptions(options, selected, (value) => {
    const target = targetFromKey(value)
    const server = servers.find(({ id }) => id === target.parent.id)
    return {
      value,
      label: target.item_id,
      group: server?.name ?? `Unavailable server · ${target.parent.id}`,
    }
  })
}
