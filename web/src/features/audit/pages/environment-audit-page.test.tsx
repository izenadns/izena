// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vite-plus/test'

import { ApiError } from '@/lib/api/errors'
import type { EnvironmentAuditSearch } from '../search'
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
const parentId = '22222222-2222-4222-8222-222222222222'
const parent = `fixture:${parentId}`
const actorId = '33333333-3333-4333-8333-333333333333'
const event: AuditEvent = {
  id: '44444444-4444-4444-8444-444444444444',
  environment_id: environmentId,
  actor_kind: 'user',
  actor_id: actorId,
  action: 'item.update',
  resource_type: 'item',
  resource_id: 'item:central/4',
  parent: { kind: 'fixture', id: parentId },
  item_id: 'opaque/?one,two',
  status: 'succeeded',
  request_id: 'request-1',
  details: { member: '42' },
  error_code: null,
  created_at: '2026-09-14T10:00:00Z',
  completed_at: '2026-09-14T10:00:01Z',
}

beforeEach(() => {
  vi.mocked(useAuditFilterChoices).mockReturnValue({
    actor: { data: [{ value: `user:${actorId}`, label: 'Historical user' }] },
    action: { data: [{ value: 'item.update', label: 'item.update' }] },
    parent: { data: [{ value: parent, label: 'Primary resource' }] },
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
    expect(screen.getByText('item.update')).toBeInTheDocument()
    expect(
      screen.getByText('parent_id', { selector: '.inline-key-value-label' }),
    ).toBeVisible()
    expect(screen.getByText(parentId)).toBeVisible()
    expect(screen.queryByText('Primary resource')).toBeNull()
    expect(
      screen.getByText('environment_id', {
        selector: '.inline-key-value-label',
      }),
    ).toBeVisible()
    expect(screen.getAllByText(environmentId)[0]).toBeVisible()
    expect(screen.queryByText('Historical user')).toBeNull()
    expect(screen.getByText(/UTC$/)).toBeInTheDocument()

    fireEvent.change(screen.getByPlaceholderText('match resource or detail…'), {
      target: { value: 'member' },
    })
    expect(onSearchChange).toHaveBeenLastCalledWith({ q: 'member' })

    rerender(
      <EnvironmentAuditPage
        environmentId={environmentId}
        search={{ q: 'member' }}
        onSearchChange={onSearchChange}
      />,
    )

    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(onSearchChange).toHaveBeenLastCalledWith({})
  })

  it('retains the parent when clearing an item filter from a drill-down', () => {
    const onSearchChange = vi.fn()
    render(
      <EnvironmentAuditPage
        environmentId={environmentId}
        search={{ parent, item_id: 'opaque/?one,two' }}
        onSearchChange={onSearchChange}
      />,
    )

    expect(useEnvironmentAuditTrail).toHaveBeenCalledWith(environmentId, {
      parent,
      itemId: 'opaque/?one,two',
      limit: 20,
    })
    expect(screen.getByText(/Filtered to /)).toBeVisible()
    fireEvent.click(screen.getByRole('button', { name: /Clear .+ filter$/ }))
    expect(onSearchChange).toHaveBeenLastCalledWith({ parent })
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
  it('resets cached pages when filters change and keeps focus during loading', async () => {
    vi.useFakeTimers()
    const first = { ...event, resource_name: 'first item' }
    const second = {
      ...event,
      id: '66666666-6666-4666-8666-666666666666',
      resource_name: 'second item',
    }
    const result = {
      isPending: false,
      isError: false,
      hasNextPage: false,
      isFetchingNextPage: false,
      fetchNextPage: vi.fn(),
      refetch: vi.fn(),
    }
    const cached = (item: AuditEvent) =>
      vi.mocked(useEnvironmentAuditTrail).mockReturnValue({
        ...result,
        data: {
          pages: [
            { items: [item], next_cursor: 'next' },
            { items: [second], next_cursor: null },
          ],
        },
      } as never)
    const page = (search: EnvironmentAuditSearch) => (
      <EnvironmentAuditPage
        environmentId={environmentId}
        search={search}
        onSearchChange={vi.fn()}
      />
    )
    cached(first)
    const { rerender } = render(
      page({ action: 'item.update|prefix', item_id: 'one', status: 'failed' }),
    )
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(screen.getByText('second item')).toBeVisible()

    // Both results have a second page. Page clamping cannot reset this cursor.
    const search = {
      action: 'item.update',
      item_id: 'prefix|one',
      status: 'failed',
    } as const
    cached({ ...first, resource_name: 'filtered item' })
    rerender(page(search))
    expect(screen.getByText('filtered item')).toBeVisible()
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(screen.getByText('second item')).toBeVisible()
    const input = screen.getByPlaceholderText('match resource or detail…')
    input.focus()
    vi.mocked(useEnvironmentAuditTrail).mockReturnValue({
      ...result,
      isPending: true,
    } as never)
    const filtered = { ...search, q: 'needle||tail' }
    rerender(page(filtered))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(300)
    })
    expect(screen.getByText('Loading audit trail…')).toBeVisible()
    expect(input).toHaveFocus()
    expect(screen.queryByText('second item')).not.toBeInTheDocument()
    cached({ ...first, resource_name: 'replacement item' })
    rerender(page(filtered))
    expect(screen.getByText('replacement item')).toBeVisible()
    expect(input).toHaveFocus()
  })
})
