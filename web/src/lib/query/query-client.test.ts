import { expect, it, vi } from 'vite-plus/test'

import { ApiError } from '@/lib/api/errors'
import { createAppQueryClient } from './query-client'
import { queryKeys } from './query-keys'

it.each([401, 403, 404])(
  'withdraws denied directory data on HTTP %i and rechecks access only for authorization failures',
  async (status) => {
    const client = createAppQueryClient()
    const key = queryKeys.identities.groupMembers('group-1')
    const capability = queryKeys.auth.capabilities('actor')
    client.setQueryData(capability, { is_system_admin: true })
    client.setQueryData(key, [{ id: 'user-1' }])
    const denied = vi.fn().mockRejectedValue(new ApiError(status, null))

    await expect(
      client.fetchQuery({
        queryKey: key,
        queryFn: denied,
        meta: { identityDirectory: true },
      }),
    ).rejects.toMatchObject({ status })

    expect(denied).toHaveBeenCalledOnce()
    expect(client.getQueryData(key)).toBeUndefined()
    expect(client.getQueryState(capability)?.isInvalidated).toBe(status !== 404)
    client.clear()
  },
)

it('does not restore a withdrawn capability after a subsequent transient failure', async () => {
  const client = createAppQueryClient()
  const key = queryKeys.auth.capabilities('actor')
  client.setQueryData(key, { is_system_admin: true })
  for (const status of [403, 503]) {
    await expect(
      client.fetchQuery({
        queryKey: key,
        queryFn: async () => {
          throw new ApiError(status, null)
        },
        retry: false,
        meta: { discardOnDenied: true },
      }),
    ).rejects.toMatchObject({ status })
    expect(client.getQueryData(key)).toBeUndefined()
  }
  client.clear()
})
