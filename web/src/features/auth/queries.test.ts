import { QueryClient } from '@tanstack/react-query'
import { afterEach, describe, expect, it } from 'vite-plus/test'

import { clearCsrfToken } from '@/lib/api/client'
import { queryKeys } from '@/lib/query/query-keys'
import { clearProtectedQueryData } from './queries'

afterEach(() => {
  clearCsrfToken()
})

describe('protected query cleanup', () => {
  it('removes user and environment data at the session boundary', async () => {
    const queryClient = new QueryClient()
    const usersKey = queryKeys.users.list('', '', 50, 0)
    const environmentKey = queryKeys.environments.list('', 20, 0)
    const auditKey = [
      ...queryKeys.audit.all('environment-1'),
      'filter-choices',
      'actor',
    ]

    queryClient.setQueryData(usersKey, { items: [{ id: 'user-1' }] })
    queryClient.setQueryData(environmentKey, { id: 'environment-1' })
    queryClient.setQueryData(queryKeys.auth.session, { user_id: 'user-1' })
    queryClient.setQueryData(queryKeys.identities.globalAdministrators, [
      { principal_id: 'user-1' },
    ])

    queryClient.setQueryData(auditKey, [{ value: 'system', label: 'System' }])
    await clearProtectedQueryData(queryClient)

    expect(queryClient.getQueryData(auditKey)).toBeUndefined()
    expect(queryClient.getQueryData(usersKey)).toBeUndefined()
    expect(queryClient.getQueryData(environmentKey)).toBeUndefined()
    expect(queryClient.getQueryData(queryKeys.auth.session)).toBeUndefined()
    expect(
      queryClient.getQueryData(queryKeys.identities.globalAdministrators),
    ).toBeUndefined()
  })
})
