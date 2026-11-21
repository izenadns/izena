import { retainSelectedOptions } from '@/components/forms/retain-selected-options'

export function zoneChoiceValue(target: {
  server_id: string
  zone_id: string
}): string {
  return JSON.stringify([target.server_id, target.zone_id])
}

export function zoneChoiceTarget(value: string) {
  const [server_id, zone_id] = JSON.parse(value) as [string, string]
  return { server_id, zone_id }
}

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
    value: zoneChoiceValue({
      server_id: item.server_id,
      zone_id: item.zone.id,
    }),
    label: item.zone.name,
    group: item.server_name,
  }))
  return retainSelectedOptions(options, selected, (value) => {
    const target = zoneChoiceTarget(value)
    const server = servers.find(({ id }) => id === target.server_id)
    return {
      value,
      label: target.zone_id,
      group: server?.name ?? `Unavailable server · ${target.server_id}`,
    }
  })
}
