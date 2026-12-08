// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vite-plus/test'

import { ApiError } from '@/lib/api/errors'
import type { AuditEvent } from '../api'
import { EnvironmentAuditPage } from './environment-audit-page'
import { useAuditFilterChoices } from '../hooks/use-audit-filter-choices'
import { useEnvironmentAuditTrail } from '../queries'

vi.mock('@/features/environments/queries', () => ({
  useEnvironmentCatalog: () => ({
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
vi.mock('../hooks/use-audit-filter-choices', () => ({
  useAuditFilterChoices: vi.fn(),
}))
vi.mock('../queries', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../queries')>()),
  useEnvironmentAuditTrail: vi.fn(),
}))

const environmentId = '11111111-1111-4111-8111-111111111111'
const serverId = '22222222-2222-4222-8222-222222222222'
const actorId = '33333333-3333-4333-8333-333333333333'
const event: AuditEvent = {
  id: '44444444-4444-4444-8444-444444444444',
  environment_id: environmentId,
  actor_kind: 'user',
  actor_id: actorId,
  action: 'zones.update',
  resource_type: 'zone',
  resource_id: 'example.test.',
  server_id: serverId,
  zone_id: 'example.test.',
  rrset_name: null,
  rrset_type: null,
  status: 'succeeded',
  request_id: 'request-1',
  details: { serial: '42' },
  error_code: null,
  created_at: '2026-09-14T10:00:00Z',
  completed_at: '2026-09-14T10:00:01Z',
}

beforeEach(() => {
  vi.mocked(useAuditFilterChoices).mockReturnValue({
    actor: { data: [{ value: `user:${actorId}`, label: 'Historical user' }] },
    action: { data: [{ value: 'zones.update', label: 'zones.update' }] },
    server: { data: [{ value: serverId, label: 'Primary PowerDNS' }] },
    status: { data: [{ value: 'succeeded', label: 'Succeeded' }] },
    failed: false,
    error: null,
    retry: vi.fn(),
    load: vi.fn(),
  } as never)
  vi.mocked(useEnvironmentAuditTrail).mockReturnValue({
    data: { pages: [{ items: [event], next_cursor: null }] },
    isPending: false,
    isError: false,
    hasNextPage: false,
    isFetchingNextPage: false,
    fetchNextPage: vi.fn(),
    refetch: vi.fn(),
  } as never)
})

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
  vi.useRealTimers()
})

describe('EnvironmentAuditPage', () => {
  it('keeps event snapshots independent of filter choices and links filters to URL state', () => {
    const onSearchChange = vi.fn()

    const { rerender } = render(
      <EnvironmentAuditPage
        environmentId={environmentId}
        search={{}}
        onSearchChange={onSearchChange}
      />,
    )

    expect(
      screen.getByRole('heading', { name: 'Audit trail' }),
    ).toBeInTheDocument()
    expect(screen.getByText('zones.update')).toBeInTheDocument()
    expect(
      screen.getByText('server_id', { selector: '.inline-key-value-label' }),
    ).toBeVisible()
    expect(screen.getByText(serverId)).toBeVisible()
    expect(screen.queryByText('Primary PowerDNS')).toBeNull()
    expect(screen.getByText(/UTC$/)).toBeInTheDocument()

    fireEvent.change(screen.getByPlaceholderText('match resource or detail…'), {
      target: { value: 'serial' },
    })
    expect(onSearchChange).toHaveBeenLastCalledWith({ q: 'serial' })

    rerender(
      <EnvironmentAuditPage
        environmentId={environmentId}
        search={{ q: 'serial' }}
        onSearchChange={onSearchChange}
      />,
    )

    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(onSearchChange).toHaveBeenLastCalledWith({})
  })

  it('passes a server drill-down through to the environment audit API, displays a clearable zone notice, and clears zone when server changes', () => {
    const onSearchChange = vi.fn()
    render(
      <EnvironmentAuditPage
        environmentId={environmentId}
        search={{ server: serverId, zone: 'example.test.' }}
        onSearchChange={onSearchChange}
      />,
    )

    expect(useEnvironmentAuditTrail).toHaveBeenCalledWith(environmentId, {
      serverId: serverId,
      zoneId: 'example.test.',
      limit: 20,
    })
    expect(screen.getByText(/Filtered to zone/)).toBeVisible()
    fireEvent.click(screen.getByRole('button', { name: 'Clear zone filter' }))
    expect(onSearchChange).toHaveBeenLastCalledWith({ server: serverId })
  })

  it('renders ForbiddenState when the audit endpoint returns 403', () => {
    vi.mocked(useEnvironmentAuditTrail).mockReturnValue({
      data: undefined,
      isPending: false,
      isError: true,
      error: new ApiError(403, {
        detail: 'Access denied',
        errors: [],
      }),
      hasNextPage: false,
      isFetchingNextPage: false,
      fetchNextPage: vi.fn(),
      refetch: vi.fn(),
    } as never)

    render(
      <EnvironmentAuditPage
        environmentId={environmentId}
        search={{}}
        onSearchChange={vi.fn()}
      />,
    )

    expect(screen.getByText('Access denied')).toBeVisible()
    expect(
      screen.queryByText('Audit trail is unavailable'),
    ).not.toBeInTheDocument()
  })
  it('resets pagination when distinct accepted filters share a delimiter signature', async () => {
    vi.useFakeTimers()
    const first = {
      ...event,
      id: '55555555-5555-4555-8555-555555555555',
      resource_id: 'first.example.',
      resource_name: 'first.example.',
    }
    const second = {
      ...event,
      id: '66666666-6666-4666-8666-666666666666',
      resource_id: 'second.example.',
      resource_name: 'second.example.',
    }
    vi.mocked(useEnvironmentAuditTrail).mockReturnValue({
      data: {
        pages: [
          { items: [first], next_cursor: 'next' },
          { items: [second], next_cursor: null },
        ],
      },
      isPending: false,
      isError: false,
      hasNextPage: false,
      isFetchingNextPage: false,
      fetchNextPage: vi.fn(),
      refetch: vi.fn(),
    } as never)
    const { rerender } = render(
      <EnvironmentAuditPage
        environmentId={environmentId}
        search={{ zone: 'example.test.', status: 'failed', q: 'needle||tail' }}
        onSearchChange={vi.fn()}
      />,
    )
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(screen.getByText('second.example.')).toBeVisible()
    screen.getByPlaceholderText('match resource or detail…').focus()
    vi.mocked(useEnvironmentAuditTrail).mockReturnValue({
      data: undefined,
      isPending: true,
      isError: false,
      hasNextPage: false,
      isFetchingNextPage: false,
      fetchNextPage: vi.fn(),
      refetch: vi.fn(),
    } as never)
    rerender(
      <EnvironmentAuditPage
        environmentId={environmentId}
        search={{ zone: 'example.test.|failed|needle', q: 'tail' }}
        onSearchChange={vi.fn()}
      />,
    )
    await act(async () => {
      await vi.advanceTimersByTimeAsync(300)
    })
    expect(screen.getByText('Loading audit trail…')).toBeVisible()
    expect(
      screen.getByPlaceholderText('match resource or detail…'),
    ).toHaveFocus()
    expect(screen.queryByText('second.example.')).not.toBeInTheDocument()
    vi.mocked(useEnvironmentAuditTrail).mockReturnValue({
      data: {
        pages: [
          {
            items: [
              {
                ...event,
                resource_id: 'replacement.example.',
                resource_name: 'replacement.example.',
              },
            ],
            next_cursor: null,
          },
        ],
      },
      isPending: false,
      isError: false,
      hasNextPage: false,
      isFetchingNextPage: false,
      fetchNextPage: vi.fn(),
      refetch: vi.fn(),
    } as never)
    rerender(
      <EnvironmentAuditPage
        environmentId={environmentId}
        search={{ zone: 'example.test.|failed|needle', q: 'tail' }}
        onSearchChange={vi.fn()}
      />,
    )
    expect(screen.getByText('replacement.example.')).toBeVisible()
    expect(
      screen.getByPlaceholderText('match resource or detail…'),
    ).toHaveFocus()
  })
})
