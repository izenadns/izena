import { QueryCache, QueryClient } from '@tanstack/react-query'
import { isApiError, isReadDenied } from '@/lib/api/errors'
import { queryKeys } from './query-keys'

export function retryQuery(failures: number, error: unknown) {
  if (
    isApiError(error) &&
    (error.code === 'provider_busy' ||
      error.code === 'provider_rate_limited' ||
      error.code === 'zone_read_busy')
  )
    return false
  return failures < 1 && !isReadDenied(error)
}

export function createAppQueryClient() {
  const queryCache = new QueryCache({
    onError(error, query) {
      const directory = query.meta?.identityDirectory
      if ((!directory && !query.meta?.discardOnDenied) || !isReadDenied(error))
        return
      // Withdraw the snapshot itself. A later failure replaces the error.
      query.setState({ data: undefined, dataUpdatedAt: 0 })
      if (directory && isApiError(error) && error.status !== 404) {
        void client.invalidateQueries({ queryKey: queryKeys.auth.all })
      }

      // Both overview reads depend on the same environment access. A peer
      // request started before the denial cannot restore that view.
      const environment = query.meta.overviewEnvironment
      if (!environment) return
      for (const peer of queryCache.getAll()) {
        if (peer === query || peer.meta?.overviewEnvironment !== environment)
          continue
        void peer.cancel({ silent: true })
        peer.setState({
          data: undefined,
          dataUpdatedAt: 0,
          fetchStatus: 'idle',
          status: 'error',
          error,
        })
      }
    },
  })
  const client = new QueryClient({
    queryCache,
    defaultOptions: {
      queries: {
        retry: retryQuery,
      },
    },
  })
  return client
}
