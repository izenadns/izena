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
import { useDNSSEC, useUpdateDNSSEC } from '@/features/dnssec/queries'
import { useEnvironmentZoneWorkspace } from '../hooks/use-environment-zone-workspace'
import {
  useDeleteRRset,
  useDeleteZone,
  useNotifyZone,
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
vi.mock('@/features/dnssec/queries', () => ({
  useDNSSEC: vi.fn(),
  useUpdateDNSSEC: vi.fn(),
}))
vi.mock('../hooks/use-environment-zone-workspace', () => ({
  useEnvironmentZoneWorkspace: vi.fn(),
}))
vi.mock('../queries', () => ({
  useDeleteRRset: vi.fn(),
  useDeleteZone: vi.fn(),
  useNotifyZone: vi.fn(),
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
    <QueryClientProvider client={client}>{content}</QueryClientProvider>,
  )
}

const environmentId = '11111111-1111-4111-8111-111111111111'
const server = {
  id: '22222222-2222-4222-8222-222222222222',
  name: 'Primary PowerDNS',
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
  vi.mocked(useNotifyZone).mockReturnValue(queryState() as never)
  vi.mocked(useDNSSEC).mockReturnValue(queryState() as never)
  vi.mocked(useUpdateDNSSEC).mockReturnValue(queryState() as never)
  vi.mocked(useDeleteRRset).mockReturnValue(queryState() as never)
  vi.mocked(useDeleteZone).mockReturnValue(queryState() as never)
  vi.mocked(useZone).mockReturnValue(queryState() as never)
  vi.mocked(useEnvironmentZoneWorkspace).mockReturnValue({
    serversQuery: queryState(),
    zonesPartial: false,
    servers: [server],
    availableServers: [server],
    zoneQueries: [],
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
      role: 'owner',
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
    vi.mocked(useDNSSEC).mockReturnValue({
      ...queryState(),
      isSuccess: true,
      data: {
        enabled: true,
        keys: [
          {
            id: 1,
            key_type: 'csk',
            active: true,
            published: true,
            key_tag: 1,
            dnskey: '257 3 13 live-key',
            ds: ['1 13 2 LIVE'],
          },
          {
            id: 2,
            key_type: 'csk',
            active: false,
            published: false,
            key_tag: 2,
            dnskey: '257 3 13 retired-key',
            ds: ['2 13 2 RETIRED'],
          },
        ],
      },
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
    ).toHaveTextContent('4')
    expect(screen.getByText('Showing 1–4 of 4 entries')).toBeVisible()
    expect(screen.getByText('257 3 13 live-key')).toBeVisible()
    expect(screen.getByText('1 13 2 LIVE')).toBeVisible()
    expect(screen.getByText('3 13 2 CHILD')).toBeVisible()
    expect(screen.getByText('257 3 13 child-key')).toBeVisible()
    expect(screen.queryByText('257 3 13 retired-key')).not.toBeInTheDocument()
    expect(screen.queryByText('2 13 2 RETIRED')).not.toBeInTheDocument()
  })
})
