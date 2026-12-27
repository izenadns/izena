// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import '@testing-library/jest-dom/vitest'
import * as transport from '@/lib/api/client'
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vite-plus/test'
import type { PickerProps } from '@/features/access/grant-catalog'
import type { ResourceParent, ResourceTarget } from '@/lib/api/openapi.gen'
import { OneTimeSecretGuardContext } from '@/contexts/one-time-secret-guard/context'
import { queryKeys } from '@/lib/query/query-keys'
import { tokenSearchDefaults } from '../token-search'
import { PersonalTokensPage } from './personal-tokens-page'

vi.mock('@tanstack/react-router', () => ({ useBlocker: vi.fn() }))

const read = vi.hoisted(() => vi.fn())
vi.mock('@/features/access/product-grants', () => {
  const query = (...key: string[]) => ({
    queryKey: key,
    queryFn: () => read(...key),
  })
  return {
    grantCatalog: {
      selection: {
        kind: 'fixture',
        parent: 'parent',
        item: 'item',
        ParentPicker: ({ selected, onChange }: PickerProps<ResourceParent>) => (
          <button type="button" onClick={() => onChange(selected.slice(1))}>
            {selected[0]?.id}
          </button>
        ),
        ItemPicker: ({ selected, onChange }: PickerProps<ResourceTarget>) => (
          <button type="button" onClick={() => onChange(selected.slice(1))}>
            {selected[0]?.item_id}
          </button>
        ),
        parentQuery: query,
        itemQuery: query,
      },
    },
  }
})

afterEach(() => {
  cleanup()
  read.mockClear()
  vi.restoreAllMocks()
})

function grants(i: number) {
  const parent = { kind: 'fixture', id: `p-${i}` }
  return [
    { environment_id: 'env', role: 'operator', parent },
    {
      environment_id: 'env',
      role: 'operator',
      parent: { ...parent, id: `other-${i}` },
    },
    { environment_id: 'env', role: 'viewer', parent, item_id: `item/${i}` },
    { environment_id: 'env', role: 'viewer', parent, item_id: `extra/${i}` },
    { environment_id: 'env', role: 'admin' },
  ]
}

function showTokens(q = '') {
  const onSearchChange = vi.fn()
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  client.setQueryData(queryKeys.auth.session, { user_id: 'me' })
  client.setQueryData(queryKeys.environments.catalog, {
    items: [{ id: 'env', name: 'Alpha' }],
  })
  client.setQueryData(
    queryKeys.users.personalTokens('me'),
    Array.from({ length: 11 }, (_, i) => ({
      id: `token-${i}`,
      name: `Token ${i}`,
      status: 'active',
      created_at: '2026-01-01T00:00:00Z',
      grants: grants(i),
    })),
  )
  render(
    <QueryClientProvider client={client}>
      <OneTimeSecretGuardContext
        value={{ phase: 'idle', notice: undefined, setPhase: vi.fn() }}
      >
        <PersonalTokensPage
          search={{ ...tokenSearchDefaults, q, page: 2, pageSize: 10 }}
          onSearchChange={onSearchChange}
        />
      </OneTimeSecretGuardContext>
    </QueryClientProvider>,
  )
  return onSearchChange
}

it('only looks up visible names and distinguishes mixed scopes even with missing entries', async () => {
  read.mockRejectedValue(new Error('Missing resource'))
  showTokens()
  await screen.findByText(
    'Alpha · Unavailable parent · p-10 · Unavailable item · item/10',
  )
  expect(
    screen.getByText('Alpha · Unavailable parent · p-10 · All items'),
  ).toBeVisible()
  expect(screen.getByText('Alpha · All items')).toBeVisible()
  expect(read).toHaveBeenCalledTimes(4)
  expect(read).toHaveBeenCalledWith('env', 'p-10')
  expect(read).toHaveBeenCalledWith('env', 'p-10', 'item/10')
})

it('requires a target in each group and restores both groups when editing is cancelled', async () => {
  read.mockRejectedValue(new Error('Missing resource'))
  const request = vi.spyOn(transport, 'apiFetch').mockResolvedValue([])
  showTokens()
  const click = (name: string) =>
    fireEvent.click(screen.getByRole('button', { name }))
  const save = () => screen.getByRole('button', { name: 'Save permissions' })
  for (const [first, last] of [
    ['p-10', 'other-10'],
    ['item/10', 'extra/10'],
  ] as const) {
    click('Edit')
    click(first)
    expect(save()).toBeEnabled()
    click(last)
    expect(save()).toBeDisabled()
    click('Cancel')
  }
  click('Edit')
  expect(screen.getAllByRole('combobox', { name: 'Environment' })).toHaveLength(
    3,
  )
  const inherit = screen.getByLabelText('Use all my current permissions')
  fireEvent.click(inherit)
  expect(screen.queryByText('item/10')).toBeNull()
  fireEvent.click(inherit)
  expect(screen.getByText('item/10')).toBeVisible()
  fireEvent.click(save())
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  const [url, options] = request.mock.calls[0]!
  expect(url).toBe('/api/v1/users/me/tokens/token-10/grants')
  expect(options?.method).toBe('PUT')
  expect(JSON.parse(options?.body as string)).toEqual({ grants: grants(10) })
})

it('keeps the second page while matching parent and item names are pending', async () => {
  const lookup = Promise.withResolvers<void>()
  read.mockImplementation(
    async (_env: string, parent: string, item?: string) => {
      await lookup.promise
      return { name: item ? `Matching ${item}` : `Catalog ${parent}` }
    },
  )
  const onSearchChange = showTokens('matching')
  expect(screen.getByRole('status').textContent).toBe('Loading tokens…')
  expect(onSearchChange).not.toHaveBeenCalled()
  lookup.resolve()
  await screen.findByText('Alpha · Catalog p-10 · Matching item/10')
  expect(onSearchChange).not.toHaveBeenCalled()
})
