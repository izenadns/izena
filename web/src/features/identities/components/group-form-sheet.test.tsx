// @vitest-environment jsdom

import * as transport from '@/lib/api/client'
import { ApiError } from '@/lib/api/errors'
import { queryKeys } from '@/lib/query/query-keys'
import { userCatalogQueryOptions } from '@/features/users/queries'
import {
  QueryClient,
  QueryClientProvider,
  QueryObserver,
} from '@tanstack/react-query'
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, expect, it, vi } from 'vite-plus/test'
import type { Group } from '../api'
import { GroupFormSheet } from './group-form-sheet'

const group: Group = {
  id: 'group',
  name: 'Operators',
  description: 'Incident operators',
  member_ids: [],
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}
const member = {
  id: 'member',
  display_name: 'Avery',
  email: 'avery@example.test',
  identity_provider: 'local' as const,
  status: 'active' as const,
  must_change_password: false,
  created_at: group.created_at,
  updated_at: group.updated_at,
}
const dispose: Array<() => void> = []

afterEach(() => {
  cleanup()
  dispose.splice(0).forEach((close) => close())
  vi.restoreAllMocks()
})

function setup(existing?: Group, refreshGate?: Promise<void>) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  client.setQueryData(userCatalogQueryOptions().queryKey, { items: [member] })
  const accessKeys = [
    queryKeys.environments.detail('alpha'),
    queryKeys.environments.grants('alpha'),
    queryKeys.parents.detail('alpha', { kind: 'fixture', id: 'parent' }),
    queryKeys.items.detail(
      'alpha',
      { kind: 'fixture', id: 'parent' },
      'example',
    ),
  ]
  const auditKeys = ['alpha', 'beta'].map((environmentId) => [
    ...queryKeys.audit.all(environmentId),
    'filter-choices',
    'actor',
  ])
  for (const key of auditKeys) client.setQueryData(key, [])
  const capabilityKey = queryKeys.auth.capabilities('actor')
  const administratorsKey = queryKeys.identities.globalAdministrators
  let isAdmin = true
  const access = () => ({ role: isAdmin ? 'owner' : 'viewer' })
  let rejectMembership = false
  const capabilities = () => ({ is_system_admin: isAdmin })
  const administrators = () =>
    isAdmin ? [{ principal_kind: 'group', principal_id: group.id }] : []
  const refresh = vi.fn(async () => {
    if (!isAdmin) await refreshGate
  })
  function observe<T>(queryKey: readonly unknown[], read: () => T) {
    const observer = new QueryObserver(client, {
      queryKey,
      queryFn: async () => {
        await refresh()
        return read()
      },
      initialData: read(),
      staleTime: Infinity,
    })
    dispose.push(observer.subscribe(() => {}))
  }
  observe(capabilityKey, capabilities)
  observe(administratorsKey, administrators)
  for (const key of accessKeys) observe(key, access)
  dispose.push(() => client.clear())
  const writes: { method: string; body: unknown }[] = []
  vi.spyOn(transport, 'apiFetch').mockImplementation(async (_url, options) => {
    if (options?.method === 'GET') return { items: [member], total: 1 } as never
    const method = options?.method ?? ''
    writes.push({ method, body: JSON.parse(options?.body as string) })
    if (method === 'PUT') {
      if (rejectMembership)
        throw new ApiError(503, {
          code: 'identity_service_unavailable',
          detail: 'Membership unavailable',
          errors: [],
        })
      isAdmin = false
    }
    return group as never
  })
  const onClose = vi.fn(() => {
    expect(client.getQueryData(capabilityKey)).toEqual(capabilities())
    expect(client.getQueryData(administratorsKey)).toEqual(administrators())
    for (const key of accessKeys)
      expect(client.getQueryData(key)).toEqual(access())
  })
  render(
    <QueryClientProvider client={client}>
      <GroupFormSheet group={existing} onClose={onClose} />
    </QueryClientProvider>,
  )
  return {
    writes,
    refresh,
    readsPerRefresh: accessKeys.length + 2,
    onClose,
    client,
    auditKeys,
    rejectMembership: () => {
      rejectMembership = true
    },
    acceptMembership: () => {
      rejectMembership = false
    },
  }
}

function editGroup() {
  fireEvent.change(screen.getByRole('textbox', { name: /^Name$/ }), {
    target: { value: 'Incident operators' },
  })
  fireEvent.click(screen.getByRole('button', { name: 'Choose members' }))
  fireEvent.click(screen.getByRole('checkbox', { name: /Avery/ }))
  fireEvent.keyDown(window, { key: 'Escape' })
}

it.each(['create', 'update'] as const)(
  'refreshes permissions once after %s and membership complete, before closing',
  async (operation) => {
    let release!: () => void
    const refreshGate = new Promise<void>((resolve) => {
      release = resolve
    })
    const result = setup(
      operation === 'update' ? group : undefined,
      refreshGate,
    )
    editGroup()
    fireEvent.click(
      screen.getByRole('button', {
        name: operation === 'update' ? 'Save changes' : 'Create group',
      }),
    )
    await waitFor(() => expect(result.writes).toHaveLength(2))
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeDisabled()
    expect(result.onClose).not.toHaveBeenCalled()
    release()
    await waitFor(() => expect(result.onClose).toHaveBeenCalledOnce())
    // Each mounted query reads once, after the composed save finishes.
    expect(result.refresh).toHaveBeenCalledTimes(result.readsPerRefresh)
    for (const key of result.auditKeys)
      expect(result.client.getQueryState(key)?.isInvalidated).toBe(true)
  },
)

it('refreshes a partial save and retries membership without creating or renaming again', async () => {
  const result = setup()
  result.rejectMembership()
  editGroup()
  fireEvent.click(screen.getByRole('button', { name: 'Create group' }))
  await waitFor(() =>
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Membership unavailable',
    ),
  )
  await waitFor(() =>
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeEnabled(),
  )
  expect(result.onClose).not.toHaveBeenCalled()
  expect(result.refresh).toHaveBeenCalledTimes(result.readsPerRefresh)
  result.acceptMembership()
  fireEvent.click(screen.getByRole('button', { name: 'Save changes' }))
  await waitFor(() => expect(result.onClose).toHaveBeenCalledOnce())
  expect(result.writes).toEqual([
    { method: 'POST', body: { name: 'Incident operators', description: '' } },
    { method: 'PUT', body: { user_ids: ['member'] } },
    { method: 'PUT', body: { user_ids: ['member'] } },
  ])
  expect(result.refresh).toHaveBeenCalledTimes(2 * result.readsPerRefresh)
})

it('closes an unchanged group without writing or refreshing permissions', async () => {
  const result = setup(group)
  fireEvent.click(screen.getByRole('button', { name: 'Save changes' }))
  await waitFor(() => expect(result.onClose).toHaveBeenCalledOnce())
  expect(result.writes).toEqual([])
  expect(result.refresh).not.toHaveBeenCalled()
})
