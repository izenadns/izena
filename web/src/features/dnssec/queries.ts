import * as generated from '@/lib/api/openapi.gen'
import { useQueryClient } from '@tanstack/react-query'

import { invalidateZones } from '@/features/zones/queries'
import { queryKeys } from '@/lib/query/query-keys'

export function useDNSSEC(
  environmentId: string,
  serverId: string,
  zoneId: string,
  { enabled = true }: { enabled?: boolean } = {},
) {
  return generated.useGetDNSSEC(environmentId, serverId, zoneId, {
    query: {
      queryKey: queryKeys.dnssec.detail(environmentId, serverId, zoneId),
      enabled: enabled && Boolean(environmentId && serverId && zoneId),
      staleTime: 10_000,
    },
  })
}

export function useUpdateDNSSEC() {
  const queryClient = useQueryClient()
  return generated.useUpdateDNSSEC({
    mutation: {
      onSettled: (_state, _error, { environmentId, serverId, zoneId }) =>
        invalidateZones(queryClient, environmentId, serverId, zoneId),
    },
  })
}
