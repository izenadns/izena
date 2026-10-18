import { QueryClient } from '@tanstack/react-query'

import { describe, expect, it } from 'vite-plus/test'

import { queryKeys } from '@/lib/query/query-keys'

import { invalidateAuditQueries } from './queries'

function catalogs() {
  const client = new QueryClient()
  const keys = {
    alpha: [...queryKeys.audit.all('alpha'), 'filter-choices', 'actor'],
    server: [...queryKeys.audit.serverAll('alpha', 'server'), { limit: 5 }],
    beta: [...queryKeys.audit.all('beta'), 'trail', {}],
    directory: queryKeys.servers.catalog('alpha'),
  }
  for (const key of Object.values(keys)) client.setQueryData(key, [])
  return { client, keys }
}
describe('audit invalidation families', () => {
  it('invalidates audit families across environments without unrelated resources', async () => {
    const { client, keys } = catalogs()
    await invalidateAuditQueries(client)
    for (const name of ['alpha', 'server', 'beta'] as const)
      expect(client.getQueryState(keys[name])?.isInvalidated).toBe(true)
    expect(client.getQueryState(keys.directory)?.isInvalidated).toBe(false)
  })
})
