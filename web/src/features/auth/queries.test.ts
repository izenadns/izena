import { QueryClient } from '@tanstack/react-query'
import { afterEach, expect, it } from 'vite-plus/test'

import { clearCsrfToken, getCsrfToken, setCsrfToken } from '@/lib/api/client'
import { queryKeys } from '@/lib/query/query-keys'
import { clearProtectedQueryData } from './queries'

afterEach(clearCsrfToken)

it('discards the previous session, protected data and CSRF token together', async () => {
  const client = new QueryClient()
  const protectedKeys = [
    queryKeys.auth.session,
    queryKeys.auth.capabilities('user-1'),
    queryKeys.users.list('', '', 50, 0),
    queryKeys.users.personalTokens('user-1'),
    queryKeys.identities.globalAdministrators,
    queryKeys.environments.list('', 20, 0),
    [...queryKeys.audit.all('environment-1'), 'filter-choices', 'actor'],
  ]
  for (const key of protectedKeys)
    client.setQueryData(key, { user_id: 'user-1' })
  setCsrfToken(crypto.randomUUID())

  await clearProtectedQueryData(client)

  expect(getCsrfToken()).toBeNull()
  for (const key of protectedKeys)
    expect(client.getQueryState(key)).toBeUndefined()
})
