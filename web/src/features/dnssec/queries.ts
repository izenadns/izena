import * as generated from '@/lib/api/openapi.gen'
import { useZoneSettlement } from '@/features/zones/queries'

export function useUpdateDNSSEC() {
  return generated.useUpdateDNSSEC({
    mutation: { onSettled: useZoneSettlement() },
  })
}
