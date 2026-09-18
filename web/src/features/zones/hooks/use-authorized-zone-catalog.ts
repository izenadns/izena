import { useEnvironmentZoneWorkspace } from './use-environment-zone-workspace'

/** Shared authorized choices for access and credential editors. */
export function useAuthorizedZoneCatalog(
  environmentId: string,
  enabled = true,
) {
  const workspace = useEnvironmentZoneWorkspace(enabled ? environmentId : '')
  const pending = workspace.serversQuery.isPending || workspace.zonesPending
  const error = workspace.serversQuery.error ?? workspace.zonesError
  return {
    items: workspace.entries.map(({ server, zone }) => ({
      server_id: server.id,
      server_name: server.name,
      zone,
    })),
    isPending: enabled && Boolean(environmentId) && pending,
    isError: enabled && Boolean(error),
    partial: workspace.zonesPartial,
  }
}
