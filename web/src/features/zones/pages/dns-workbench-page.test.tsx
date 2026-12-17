// @vitest-environment jsdom
import { dnsSearchDefaults } from '../search'

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import '@testing-library/jest-dom/vitest'
import {
  cleanup,
  fireEvent,
  render as renderComponent,
  screen,
} from '@testing-library/react'
import type { AnchorHTMLAttributes, ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vite-plus/test'

import { useEnvironmentAudit } from '@/features/audit/queries'
import { ToastProvider } from '@/components/feedback/toast'
import { useUpdateDNSSEC } from '@/features/dnssec/queries'
import { useEnvironmentZoneWorkspace } from '../hooks/use-environment-zone-workspace'
import {
  useDeleteRecord,
  useDeleteRRset,
  useDeleteZone,
  useZoneAction,
  useZone,
} from '../queries'
import { DnsWorkbenchPage } from './dns-workbench-page'

vi.mock('@tanstack/react-router', () => ({
  Link: ({
    children,
    ...props
  }: { children: ReactNode } & Record<string, unknown>) => (
    <a {...(props as AnchorHTMLAttributes<HTMLAnchorElement>)}>{children}</a>
  ),
}))

vi.mock('@/features/environments/queries', () => ({
  useEnvironmentCatalog: () => ({
    refetch: vi.fn(),
    data: {
      items: [
        {
          id: '11111111-1111-4111-8111-111111111111',
          name: 'Production',
          role: 'owner',
        },
      ],
    },
  }),
}))
vi.mock('@/features/audit/queries', () => ({
  useEnvironmentAudit: vi.fn(),
}))
vi.mock('@/features/dnssec/queries', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/features/dnssec/queries')>()),
  useUpdateDNSSEC: vi.fn(),
}))
vi.mock('../hooks/use-environment-zone-workspace', () => ({
  useEnvironmentZoneWorkspace: vi.fn(),
}))
vi.mock('../queries', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../queries')>()),
  useDeleteRecord: vi.fn(),
  useDeleteRRset: vi.fn(),
  useDeleteZone: vi.fn(),
  useZoneAction: vi.fn(),
  useZone: vi.fn(),
  invalidateZones: vi.fn(),
}))
vi.mock('../components/central-zone-form-sheet', () => ({
  CentralZoneFormSheet: ({ onClose }: { onClose: () => void }) => (
    <div role="dialog" aria-label="New zone form">
      <button onClick={onClose}>Close</button>
    </div>
  ),
}))
vi.mock('../components/rrset-editor-sheet', () => ({
  RRsetEditorSheet: () => null,
}))

function render(content: ReactNode) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return renderComponent(
    <QueryClientProvider client={client}>
      <ToastProvider>{content}</ToastProvider>
    </QueryClientProvider>,
  )
}

const environmentId = '11111111-1111-4111-8111-111111111111'
const server = {
  id: '22222222-2222-4222-8222-222222222222',
  name: 'Primary PowerDNS',
  settings: {},
  role: 'owner',
  last_test_status: 'passed',
}

const queryState = () => ({
  error: null,
  isError: false,
  isPending: false,
  mutateAsync: vi.fn(),
  refetch: vi.fn(),
  reset: vi.fn(),
})

beforeEach(() => {
  vi.mocked(useEnvironmentAudit).mockReturnValue({
    data: { items: [] },
    ...queryState(),
  } as never)
  vi.mocked(useZoneAction).mockReturnValue(queryState() as never)
  vi.mocked(useUpdateDNSSEC).mockReturnValue(queryState() as never)
  vi.mocked(useDeleteRecord).mockReturnValue(queryState() as never)
  vi.mocked(useDeleteRRset).mockReturnValue(queryState() as never)
  vi.mocked(useDeleteZone).mockReturnValue(queryState() as never)
  vi.mocked(useZone).mockReturnValue(queryState() as never)
  vi.mocked(useEnvironmentZoneWorkspace).mockReturnValue({
    serversQuery: queryState(),
    zonesPartial: false,
    servers: [server],
    availableServers: [server],
    zoneQueries: [],
    pagination: () => ({
      hasMore: false,
      pending: false,
      error: false,
      loadMore: vi.fn(),
    }),
    entries: [],
    zonesPending: false,
    zonesError: null,
    unreachableServers: [],
    hasServers: true,
  } as never)
})

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('DnsWorkbenchPage', () => {
  it('opens the new-zone form from the no-zones state', () => {
    render(
      <DnsWorkbenchPage
        search={dnsSearchDefaults}
        onSearchChange={vi.fn()}
        environmentId={environmentId}
        onSelectionChange={vi.fn()}
      />,
    )

    const newZoneButton = screen.getByRole('button', { name: '+ New zone' })
    expect(newZoneButton).toBeEnabled()
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()

    fireEvent.click(newZoneButton)

    expect(screen.getByRole('dialog', { name: 'New zone form' })).toBeVisible()
  })

  it('retries the standard server inventory when discovery fails', () => {
    const refetch = vi.fn()
    vi.mocked(useEnvironmentZoneWorkspace).mockReturnValue({
      serversQuery: {
        ...queryState(),
        error: new Error('server discovery failed'),
        isError: true,
        refetch,
      },
      zonesPartial: false,
      servers: [],
      availableServers: [],
      zoneQueries: [],
      pagination: () => ({
        hasMore: false,
        pending: false,
        error: false,
        loadMore: vi.fn(),
      }),
      entries: [],
      zonesPending: false,
      zonesError: null,
      unreachableServers: [],
      hasServers: false,
    } as never)

    render(
      <DnsWorkbenchPage
        search={dnsSearchDefaults}
        onSearchChange={vi.fn()}
        environmentId={environmentId}
        onSelectionChange={vi.fn()}
      />,
    )

    fireEvent.click(screen.getByRole('button', { name: 'Try again' }))

    expect(refetch).toHaveBeenCalledOnce()
  })
  it('shows published apex keys alongside child delegation records', () => {
    const zone = {
      id: 'example.test.',
      name: 'example.test.',
      kind: 'native',
      capabilities: {
        update_zone_kinds: [],
        record_types: ['A'],
        custom_record_types: false,
        managed_record_types: ['DNSKEY', 'DS'],
        record_model: 'rrsets',
        ttl: { automatic: false, minimum: 0, maximum: 2147483647 },
        write_rrsets: true,
        view_soa: true,
        edit_soa: false,
        record_comments: false,
        dnssec: { inspect: true, key_metadata: true, signing: 'unknown' },
        actions: [],
      },
      role: 'owner',
      published_rrsets: [
        {
          name: 'example.test.',
          type: 'DNSKEY',
          records: ['257 3 13 live-key'],
        },
      ],
      rrsets: [
        {
          name: 'child.example.test.',
          type: 'DS',
          ttl: 300,
          records: [{ content: '3 13 2 CHILD', disabled: false }],
          comments: [],
        },
        {
          name: 'child.example.test.',
          type: 'DNSKEY',
          ttl: 300,
          records: [{ content: '257 3 13 child-key', disabled: false }],
          comments: [],
        },
      ],
    }
    vi.mocked(useEnvironmentZoneWorkspace).mockReturnValue({
      serversQuery: queryState(),
      zonesPartial: false,
      servers: [server],
      availableServers: [server],
      zoneQueries: [],
      pagination: () => ({
        hasMore: false,
        pending: false,
        error: false,
        loadMore: vi.fn(),
      }),
      entries: [{ key: `${server.id}:${zone.id}`, server, zone }],
      zonesPending: false,
      zonesError: null,
      unreachableServers: [],
      hasServers: true,
    } as never)
    vi.mocked(useZone).mockReturnValue({
      ...queryState(),
      data: zone,
      isSuccess: true,
    } as never)
    render(
      <DnsWorkbenchPage
        search={dnsSearchDefaults}
        onSearchChange={vi.fn()}
        environmentId={environmentId}
        onSelectionChange={vi.fn()}
      />,
    )
    expect(
      screen.getByText('RRsets', { exact: true }).parentElement,
    ).toHaveTextContent('3')
    expect(screen.getByText('Showing 1–3 of 3 entries')).toBeVisible()
    expect(screen.getByText('257 3 13 live-key')).toBeVisible()
    expect(screen.getByText('3 13 2 CHILD')).toBeVisible()
    expect(screen.getByText('257 3 13 child-key')).toBeVisible()
  })

  it('keeps distinct row IDs for overlapping published RRsets and expands individual-record published values one-per-row', () => {
    const overlappingZone = {
      id: 'example.test.',
      name: 'example.test.',
      kind: 'native',
      role: 'owner',
      record_count: 2,
      rrset_count: 2,
      capabilities: {
        update_zone_kinds: [],
        record_types: ['A'],
        custom_record_types: false,
        managed_record_types: ['DNSKEY'],
        record_model: 'rrsets',
        ttl: { automatic: false, minimum: 0, maximum: 2147483647 },
        write_rrsets: true,
        view_soa: true,
        edit_soa: false,
        record_comments: false,
        dnssec: { inspect: true, key_metadata: true, signing: 'unknown' },
        actions: [],
      },
      rrsets: [
        {
          name: 'example.test.',
          type: 'DNSKEY',
          ttl: 300,
          records: [{ content: '257 3 13 stored-key', disabled: false }],
          comments: [],
        },
      ],
      published_rrsets: [
        {
          name: 'example.test.',
          type: 'DNSKEY',
          records: ['257 3 13 stored-key', '256 3 13 published-zsk'],
        },
      ],
    }
    vi.mocked(useEnvironmentZoneWorkspace).mockReturnValue({
      serversQuery: queryState(),
      zonesPartial: false,
      servers: [server],
      availableServers: [server],
      zoneQueries: [],
      pagination: () => ({
        hasMore: false,
        pending: false,
        error: false,
        loadMore: vi.fn(),
      }),
      entries: [
        {
          key: `${server.id}:${overlappingZone.id}`,
          server,
          zone: overlappingZone,
        },
      ],
      zonesPending: false,
      zonesError: null,
      unreachableServers: [],
      hasServers: true,
    } as never)
    vi.mocked(useZone).mockReturnValue({
      ...queryState(),
      data: overlappingZone,
      isSuccess: true,
    } as never)

    render(
      <DnsWorkbenchPage
        search={dnsSearchDefaults}
        onSearchChange={vi.fn()}
        environmentId={environmentId}
        onSelectionChange={vi.fn()}
      />,
    )
    expect(screen.getByText('257 3 13 stored-key')).toBeVisible()
    expect(screen.getByText('256 3 13 published-zsk')).toBeVisible()
    expect(screen.getByText('Showing 1–2 of 2 entries')).toBeVisible()
    cleanup()

    const recordsZone = {
      id: 'records.test.',
      name: 'records.test.',
      kind: 'primary',
      role: 'owner',
      record_count: 3,
      capabilities: {
        update_zone_kinds: [],
        record_types: ['A', 'NS'],
        custom_record_types: false,
        managed_record_types: ['SOA'],
        record_model: 'records',
        ttl: { automatic: true, minimum: 60, maximum: 86400 },
        write_records: true,
        view_soa: true,
        edit_soa: false,
        record_comments: false,
        dnssec: { inspect: false, key_metadata: false, signing: 'unknown' },
        actions: [],
      },
      rrsets: [],
      records: [
        {
          id: 'rec-1',
          name: 'www.records.test.',
          type: 'A',
          ttl: 300,
          content: '192.0.2.10',
          disabled: false,
          comments: [],
        },
      ],
      published_rrsets: [
        {
          name: 'records.test.',
          type: 'NS',
          ttl: 3600,
          records: ['ns1.provider.test.', 'ns2.provider.test.'],
        },
      ],
    }
    vi.mocked(useEnvironmentZoneWorkspace).mockReturnValue({
      serversQuery: queryState(),
      zonesPartial: false,
      servers: [server],
      availableServers: [server],
      zoneQueries: [],
      pagination: () => ({
        hasMore: false,
        pending: false,
        error: false,
        loadMore: vi.fn(),
      }),
      entries: [
        { key: `${server.id}:${recordsZone.id}`, server, zone: recordsZone },
      ],
      zonesPending: false,
      zonesError: null,
      unreachableServers: [],
      hasServers: true,
    } as never)
    vi.mocked(useZone).mockReturnValue({
      ...queryState(),
      data: recordsZone,
      isSuccess: true,
    } as never)

    render(
      <DnsWorkbenchPage
        search={dnsSearchDefaults}
        onSearchChange={vi.fn()}
        environmentId={environmentId}
        onSelectionChange={vi.fn()}
      />,
    )
    expect(
      screen.getByText('Records', { exact: true }).parentElement,
    ).toHaveTextContent('3')
    expect(screen.getByText('Showing 1–3 of 3 entries')).toBeVisible()
    expect(screen.getByText('ns1.provider.test.')).toBeVisible()
    expect(screen.getByText('ns2.provider.test.')).toBeVisible()
  })
})
