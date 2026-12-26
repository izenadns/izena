import { useServerInventory } from '@/features/servers/queries'
import { isServerReadEligible } from '@/features/servers/status'
import { combineZonePagination, useZonePages } from './use-zone-pages'

/** Access and token pickers always address physical provider zones. */
export function useAuthorizedZoneCatalog(
  environmentId: string,
  enabled = true,
) {
  const active = enabled && Boolean(environmentId)
  const inventory = useServerInventory(active ? environmentId : '')
  const servers = inventory.data?.items ?? []
  const readable = servers.filter((server) =>
    isServerReadEligible(server.last_test_status),
  )
  const pages = useZonePages(environmentId, readable)
  const failed = inventory.isError || pages.some(({ first }) => first.isError)
  return {
    items: pages.flatMap(({ id, items }, index) =>
      items.map((zone) => ({
        server_id: id,
        server_name: readable[index]!.name,
        zone,
      })),
    ),
    servers,
    isPending:
      active &&
      (inventory.isPending || pages.some(({ first }) => first.isPending)),
    isError: active && failed,
    partial: failed || readable.length !== servers.length,
    pagination: combineZonePagination(pages.map((page) => page.pagination)),
    retry: () => {
      if (inventory.isError) void inventory.refetch()
      for (const { first } of pages) if (first.isError) void first.refetch()
    },
  }
}
