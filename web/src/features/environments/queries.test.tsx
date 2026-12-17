// @vitest-environment jsdom

import { clearCsrfToken, setCsrfToken } from '@/lib/api/client'

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import '@testing-library/jest-dom/vitest'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vite-plus/test'

import { queryKeys } from '@/lib/query/query-keys'
import {
  useCreateEnvironment,
  useDeleteEnvironment,
  useUpdateEnvironment,
} from './queries'

afterEach(() => {
  clearCsrfToken()

  cleanup()
  vi.restoreAllMocks()
})

describe('environment mutations', () => {
  for (const operation of ['create', 'update'] as const) {
    it.each([200, 503])(
      `${operation} refreshes metadata without staling DNS (HTTP %i)`,
      async (status) => {
        vi.spyOn(globalThis, 'fetch').mockResolvedValue(
          Response.json({ id: 'environment' }, { status }),
        )
        const client = new QueryClient({
          defaultOptions: { mutations: { retry: false } },
        })
        const keys = {
          catalog: queryKeys.environments.catalog,
          page: queryKeys.environments.list('', 20, 20),
          census: queryKeys.environments.census('environment'),
          activity: queryKeys.audit.all('environment'),
          server: queryKeys.servers.detail('environment', 'server'),
          zones: queryKeys.zones.all('environment', 'server'),
          dnssec: queryKeys.dnssec.detail('environment', 'server', 'example.'),
          otherActivity: queryKeys.audit.all('other-environment'),
          otherDNS: queryKeys.zones.detail(
            'other-environment',
            'server',
            'other.',
          ),
        }
        for (const key of Object.values(keys)) client.setQueryData(key, [])
        const wrapper = ({ children }: { children: ReactNode }) => (
          <QueryClientProvider client={client}>{children}</QueryClientProvider>
        )
        const { result } = renderHook(
          () => ({
            create: useCreateEnvironment(),
            update: useUpdateEnvironment(),
          }),
          { wrapper },
        )
        try {
          await act(async () => {
            const mutation = result.current[operation].mutateAsync({
              environmentId: 'environment',
              data: { name: 'Changed name' },
            })
            if (status === 200) await mutation
            else await expect(mutation).rejects.toMatchObject({ status })
          })
          for (const name of ['catalog', 'page'] as const)
            expect(client.getQueryState(keys[name])?.isInvalidated).toBe(true)
          expect(client.getQueryState(keys.census)?.isInvalidated).toBe(
            operation === 'update',
          )
          expect(client.getQueryState(keys.activity)?.isInvalidated).toBe(
            operation === 'update',
          )
          for (const name of [
            'server',
            'zones',
            'dnssec',
            'otherActivity',
            'otherDNS',
          ] as const)
            expect(client.getQueryState(keys[name])?.isInvalidated).toBe(false)
        } finally {
          client.clear()
        }
      },
    )
  }

  it.each([204, 503])(
    'deletion removes its subtree only after success (HTTP %i)',
    async (status) => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue(
        status === 204
          ? new Response(null, { status })
          : Response.json({ detail: 'Unavailable' }, { status }),
      )
      const client = new QueryClient({
        defaultOptions: { mutations: { retry: false } },
      })
      const targetKeys = [
        queryKeys.environments.grants('environment'),
        queryKeys.servers.catalog('environment'),
        queryKeys.zones.detail('environment', 'server', 'example.'),
        queryKeys.dnssec.detail('environment', 'server', 'example.'),
        queryKeys.audit.all('environment'),
      ]
      const inventoryKeys = [
        queryKeys.environments.catalog,
        queryKeys.environments.list('', 20, 0),
      ]
      const sibling = queryKeys.zones.detail(
        'other-environment',
        'server',
        'other.',
      )
      for (const key of [...targetKeys, ...inventoryKeys, sibling])
        client.setQueryData(key, [])
      const wrapper = ({ children }: { children: ReactNode }) => (
        <QueryClientProvider client={client}>{children}</QueryClientProvider>
      )
      const { result } = renderHook(() => useDeleteEnvironment(), { wrapper })
      try {
        await act(async () => {
          const deletion = result.current.mutateAsync({
            environmentId: 'environment',
          })
          if (status === 204) await deletion
          else await expect(deletion).rejects.toMatchObject({ status })
        })
        for (const target of targetKeys) {
          if (status === 204)
            expect(client.getQueryState(target)).toBeUndefined()
          else expect(client.getQueryState(target)?.isInvalidated).toBe(true)
        }
        for (const inventory of inventoryKeys)
          expect(client.getQueryState(inventory)?.isInvalidated).toBe(true)
        expect(client.getQueryState(sibling)?.isInvalidated).toBe(false)
      } finally {
        client.clear()
      }
    },
  )
})

beforeEach(() => setCsrfToken('test-csrf-token'))
