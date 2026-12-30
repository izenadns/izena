import { useQueryClient } from '@tanstack/react-query'
import { useEffect } from 'react'

import { useSystemAccess } from '@/features/auth/queries'
import { isUnauthorized } from '@/lib/api/errors'
import { queryKeys } from '@/lib/query/query-keys'

// The navigation observer stays mounted even after leaving the directory.
export function useIdentityNavigation(enabled: boolean) {
  const client = useQueryClient()
  const { capability, denied, isSystemAdmin } = useSystemAccess({
    enabled,
    poll: true,
  })
  useEffect(() => {
    if (!denied) return
    client.removeQueries({
      predicate: (query) => query.meta?.identityDirectory === true,
    })
    if (isUnauthorized(capability.error))
      void client.invalidateQueries({ queryKey: queryKeys.auth.session })
  }, [client, denied, capability.error])
  return isSystemAdmin
}
