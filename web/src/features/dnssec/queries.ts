import * as generated from '@/lib/api/openapi.gen'
import { useQueryClient } from '@tanstack/react-query'

import { invalidateZones } from '@/features/zones/queries'
export function useUpdateDNSSEC() {
  const queryClient = useQueryClient()
  return generated.useUpdateDNSSEC({
    mutation: {
      onSettled: (_state, _error, { environmentId, serverId, zoneId }) =>
        invalidateZones(queryClient, environmentId, serverId, zoneId),
    },
  })
}
