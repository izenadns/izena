// @vitest-environment jsdom

import {
  act,
  cleanup,
  fireEvent,
  screen,
  waitFor,
} from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, expect, it, vi } from 'vite-plus/test'

import { renderPermissionDraft } from './permission-test-helpers'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

it.each(['servers', 'zones'] as const)(
  'pauses unused %s discovery and restores the selected targets',
  async (scope) => {
    const read = vi.spyOn(globalThis, 'fetch').mockImplementation((request) => {
      const path = new URL(
        request instanceof Request ? request.url : request,
        'https://app.test',
      ).pathname
      const data = path.endsWith('/zones')
        ? [{ id: 'example.test.', name: 'example.test.', kind: 'native' }]
        : {
            items: [
              { id: 'server', name: 'Primary', last_test_status: 'passed' },
            ],
            total: 1,
          }
      return Promise.resolve(Response.json(data, { status: 200 }))
    })
    const { client, allAccess } = renderPermissionDraft({
      scope: scope === 'servers' ? 'parents' : 'items',
      selectedParents: [{ kind: 'dns.server', id: 'server' }],
      selectedTargets: [
        {
          parent: { kind: 'dns.server', id: 'server' },
          item_id: 'example.test.',
        },
      ],
    })
    expect(read).not.toHaveBeenCalled()
    fireEvent.click(allAccess)
    const pickerName = `Choose ${scope} · 1 selected`
    await waitFor(() =>
      expect(screen.getByRole('button', { name: pickerName })).toBeEnabled(),
    )
    expect(read).toHaveBeenCalledTimes(scope === 'zones' ? 2 : 1)
    const requests = read.mock.calls.length
    fireEvent.click(allAccess)
    await act(async () => {
      await client.invalidateQueries()
    })
    expect(read).toHaveBeenCalledTimes(requests)
    fireEvent.click(allAccess)
    await waitFor(() =>
      expect(screen.getByRole('button', { name: pickerName })).toBeEnabled(),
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
