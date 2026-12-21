// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { useState } from 'react'
import { afterEach, expect, it, vi } from 'vite-plus/test'

import { useAppForm } from '@/components/forms/use-app-form'
import type { TokenGrantDraft } from '../personal-token-draft'
import { TokenPermissionFields } from './token-permission-fields'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

it.each(['servers', 'zones'] as const)(
  'pauses unused %s discovery without discarding the permission draft',
  async (scope) => {
    const read = vi.spyOn(globalThis, 'fetch').mockImplementation(((
      path: string,
    ) => {
      path = new URL(path, 'https://app.test').pathname

      const data = path.endsWith('/zones')
        ? [{ id: 'example.test.', name: 'example.test.', kind: 'native' }]
        : {
            items: [
              { id: 'server', name: 'Primary', last_test_status: 'passed' },
            ],
            total: 1,
          }
      return Promise.resolve(Response.json(data, { status: 200 }))
    }) as never)
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    function Editor() {
      const form = useAppForm({ defaultValues: {} })
      const [allAccess, setAllAccess] = useState(true)
      const [grants, setGrants] = useState<TokenGrantDraft[]>([
        {
          key: 'grant',
          environmentId: 'environment',
          role: 'operator',
          scope,
          selectedServers: ['server'],
          selectedTargets: [JSON.stringify(['server', 'example.test.'])],
        },
      ])
      return (
        <form.AppForm>
          <TokenPermissionFields
            allAccess={allAccess}
            onAllAccessChange={setAllAccess}
            grants={grants}
            onGrantsChange={setGrants}
            environments={[{ id: 'environment', name: 'Production' }]}
            disabled={false}
          />
        </form.AppForm>
      )
    }
    render(
      <QueryClientProvider client={client}>
        <Editor />
      </QueryClientProvider>,
    )
    const allAccess = screen.getByRole('checkbox', {
      name: 'Use all my current permissions',
    })
    expect(read).not.toHaveBeenCalled()
    fireEvent.click(allAccess)
    expect(screen.getByRole('combobox', { name: 'Role' })).toBeEnabled()
    const pickerName = `Choose ${scope} · 1 selected`
    await waitFor(() =>
      expect(screen.getByRole('button', { name: pickerName })).toBeEnabled(),
    )
    expect(read).toHaveBeenCalledTimes(scope === 'zones' ? 2 : 1)
    const requests = read.mock.calls.length
    fireEvent.click(allAccess)
    expect(screen.queryByRole('combobox', { name: 'Role' })).toBeNull()
    await act(async () => {
      await client.invalidateQueries()
    })
    expect(read).toHaveBeenCalledTimes(requests)
    fireEvent.click(allAccess)
    await waitFor(() =>
      expect(screen.getByRole('button', { name: pickerName })).toBeEnabled(),
    )
    expect(
      screen.getByRole('combobox', { name: 'Environment' }),
    ).toHaveTextContent('Production')
    expect(screen.getByRole('combobox', { name: 'Role' })).toHaveTextContent(
      'Operator',
    )
    fireEvent.click(screen.getByRole('button', { name: pickerName }))
    expect(
      screen.getByRole('checkbox', {
        name: scope === 'zones' ? 'example.test.' : 'Primary',
      }),
    ).toBeChecked()
    client.clear()
  },
)
