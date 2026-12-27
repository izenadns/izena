// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { expect, it, vi } from 'vite-plus/test'
import * as transport from '@/lib/api/client'
import { ApiError } from '@/lib/api/errors'
import { queryKeys } from '@/lib/query/query-keys'
import { EnvironmentAccessPage } from '../pages/environment-access-page'
import { accessSearchDefaults } from '../search'
import type { ResourceTarget } from '@/lib/api/openapi.gen'
import type { PickerProps } from '../grant-catalog'
import { GrantFormSheet } from './grant-form-sheet'

vi.mock('@/features/auth/queries', () => ({
  useSystemAdminCapability: () => false,
}))
vi.mock('../product-grants', () => ({
  grantCatalog: {
    selection: {
      kind: 'fixture',
      roleDetails: {},
      item: 'item',
      ItemPicker: ({ selected, onChange }: PickerProps<ResourceTarget>) => (
        <button
          type="button"
          onClick={() =>
            onChange([
              { parent: { kind: 'fixture', id: 'a' }, item_id: 'entry' },
            ])
          }
        >
          {selected[0]?.item_id ?? 'Pick an item'}
        </button>
      ),
    },
  },
}))

it('resets the selected scope when granting ownership', () => {
  const client = new QueryClient()
  const { unmount } = render(
    <QueryClientProvider client={client}>
      <GrantFormSheet
        environmentId=""
        canManageOwners
        readOnly={false}
        refreshError={null}
        onClose={vi.fn()}
      />
    </QueryClientProvider>,
  )
  const scope = screen.getByRole('combobox', { name: 'Item scope' })
  fireEvent.keyDown(scope, { key: 's' })
  fireEvent.click(screen.getByText('Pick an item'))
  expect(screen.getByText('entry')).toBeVisible()
  fireEvent.keyDown(
    screen.getByRole('combobox', { name: 'Environment role' }),
    { key: 'o' },
  )
  expect(scope).toBeDisabled()
  expect(scope).toHaveTextContent('All items')
  expect(screen.queryByText('entry')).toBeNull()
  unmount()
  client.clear()
})

it.each(['idle', 'confirmed', 'unconfirmed'])(
  'handles a replaced grant while editing (%s)',
  async (result) => {
    const client = new QueryClient()
    const catalog = { items: [{ id: 'env', role: 'owner' }], total: 1 }
    const key = queryKeys.environments.grants('env')
    const target = (item_id: string) => ({
      parent: { kind: 'fixture', id: 'a' },
      item_id,
    })
    const grant = {
      principal_id: 'user',
      principal_name: 'Member',
      principal_kind: 'user',
      role: 'viewer',
      scope: 'selected_items',
      targets: [target('one')],
    }
    const replacement = { ...grant, targets: [target('one'), target('two')] }
    client.setQueryData(queryKeys.environments.catalog, catalog)
    client.setQueryData(key, [grant])
    const save = Promise.withResolvers<void>()
    const request = vi
      .spyOn(transport, 'apiFetch')
      .mockImplementation(async (url, options) => {
        if (options?.method === 'PATCH') return save.promise
        return url.endsWith('/grants') ? [replacement] : catalog
      })
    const { unmount } = render(
      <QueryClientProvider client={client}>
        <EnvironmentAccessPage
          environmentId="env"
          search={accessSearchDefaults}
          onSearchChange={vi.fn()}
        />
      </QueryClientProvider>,
    )
    try {
      fireEvent.click(screen.getByRole('button', { name: 'Edit items' }))
      expect(await screen.findByText('Member · viewer')).toBeVisible()
      expect(screen.queryByRole('searchbox')).toBeNull()
      expect(
        screen.queryByRole('combobox', { name: 'Environment role' }),
      ).toBeNull()
      expect(request).not.toHaveBeenCalled()
      if (result !== 'idle') {
        fireEvent.click(screen.getByRole('button', { name: 'Save items' }))
        await waitFor(() => expect(request).toHaveBeenCalledOnce())
      }
      client.setQueryData(key, [replacement])
      await screen.findByText('2 selected items')
      if (result !== 'idle') {
        expect(screen.getByRole('dialog')).toBeVisible()
        if (result === 'unconfirmed') {
          save.reject(
            new ApiError(503, {
              code: 'authorization_write_unconfirmed',
              detail: 'Check current access.',
              errors: [],
            }),
          )
          expect(await screen.findByRole('alert')).toHaveTextContent(
            'Access change unconfirmed',
          )
          expect(
            await screen.findByRole('button', { name: 'Save items' }),
          ).toBeDisabled()
          expect(screen.getByRole('button', { name: 'Cancel' })).toBeEnabled()
          return
        }
        save.resolve()
      }
      await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    } finally {
      request.mockRestore()
      unmount()
      client.clear()
    }
  },
)
