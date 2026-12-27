// @vitest-environment jsdom

import { fireEvent, renderHook, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vite-plus/test'
import { queryKeys } from '@/lib/query/query-keys'
import { createAppQueryClient } from '@/lib/query/query-client'
import {
  environment,
  mockOverview,
  renderRefreshableOverview,
  renderApp,
  panel,
  pinnedNow,
  recentEvent,
  recentActivity,
} from './overview-test-helpers'
import { useInventoryExpiry } from '@/hooks/use-inventory-expiry'
import { inventorySample } from '@/lib/product-fixture'
import type { EnvironmentCensus } from '../api'

const completeCensus: EnvironmentCensus = {
  inventory: inventorySample,
  audit_activity: [
    { day: '2026-12-06', succeeded: 1, failed: 0, started: 0, total: 1 },
    { day: '2026-12-07', succeeded: 1, failed: 1, started: 1, total: 3 },
  ],
  audit_by_resource: [
    { key: 'access', count: 3 },
    { key: 'environment', count: 1 },
  ],
}

describe('OverviewPage', () => {
  it('keeps unconfirmed writes separate and pins a resource across pointer exit', async () => {
    mockOverview(completeCensus, { id: environment.id, name: environment.name })
    renderApp()
    expect(screen.getByRole('status')).toBeVisible()
    expect(await screen.findByText('Scoped access')).toBeVisible()
    expect(
      await screen.findByRole('button', { name: /Succeeded.*2.*50%/ }),
    ).toBeVisible()
    expect(
      screen.getByRole('button', { name: /Unconfirmed.*1.*25%/ }),
    ).toBeVisible()
    expect(screen.getByRole('button', { name: /Failed.*1.*25%/ })).toBeVisible()
    expect(
      panel('Administrative writes').getByRole('application'),
    ).toHaveTextContent('TODAY')

    expect(
      panel('Administrative writes').getByRole('application'),
    ).toHaveTextContent('DEC 6')
    const resources = panel('Administrative writes by resource')
    const access = resources.getByRole('button', { name: /Access.*3.*75%/ })
    const environments = () =>
      resources
        .getByRole('img')
        .querySelector('[data-category-bar="environment"]')
    fireEvent.mouseEnter(access)
    expect(access).toHaveAttribute('aria-pressed', 'false')
    fireEvent.click(access)
    fireEvent.mouseLeave(access)
    expect(access).toHaveAttribute('aria-pressed', 'true')
    expect(environments()).toHaveAttribute('fill-opacity', '0.22')
    fireEvent.click(access)
    expect(access).toHaveAttribute('aria-pressed', 'false')
    expect(environments()).toHaveAttribute('fill-opacity', '1')
  })

  it('reloads recent activity when the user retries a failed read', async () => {
    let available = false
    mockOverview(completeCensus, environment, () =>
      available
        ? Response.json(recentActivity)
        : Response.json({}, { status: 503 }),
    )
    const { queryClient } = renderApp()
    const retry = await screen.findByRole('button', { name: 'Retry' })
    available = true
    fireEvent.click(retry)
    expect(await screen.findByText(recentEvent.resource_name)).toBeVisible()
    available = false
    await queryClient.refetchQueries({
      queryKey: queryKeys.audit.all(environment.id),
    })
    expect(await screen.findByText('Activity refresh failed.')).toBeVisible()
    expect(screen.getByText(recentEvent.resource_name)).toBeVisible()
  })

  it.each(['census', 'audit-events'])(
    'withholds both overview snapshots after a denied %s through failures, remount and focus',
    async (endpoint) => {
      const client = createAppQueryClient()
      const queryKey = ['environments', environment.id]
      client.setQueryDefaults(queryKey, { retryDelay: 0 })
      let status = 200
      let reads = 0
      const pending = Promise.withResolvers<void>()
      vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
        const path = new URL(
          input instanceof Request ? input.url : input,
          'https://app.test',
        ).pathname
        if (path === '/api/v1/environments')
          return Response.json({
            items: [environment],
            total: 1,
            limit: 100,
            offset: 0,
          })
        if (path === '/api/v1/session')
          return Response.json({ password_change_required: false })
        reads++
        if (status === 403 && !path.endsWith(`/${endpoint}`))
          await pending.promise
        else if (status !== 200) return Response.json({}, { status })
        if (path.endsWith('/census')) return Response.json(completeCensus)
        if (path.endsWith('/audit-events')) return Response.json(recentActivity)
        throw new Error(`unexpected GET ${path}`)
      })
      const first = renderApp(client)
      expect(await screen.findByText('Administrative writes')).toBeVisible()
      expect(await screen.findByText(recentEvent.resource_name)).toBeVisible()
      status = 403
      // The other snapshot may still be fresh, or a request for it may be in flight.
      const late =
        endpoint === 'census'
          ? client.refetchQueries({ queryKey: [...queryKey, 'audit-events'] })
          : undefined
      await client.invalidateQueries({ queryKey: [...queryKey, endpoint] })
      expect(await screen.findByText('Access denied')).toBeVisible()
      pending.resolve()
      await late
      expect(reads).toBe(late ? 4 : 3)
      for (const [, data] of client.getQueriesData({ queryKey }))
        expect(data).toBeUndefined()
      const expectWithdrawn = async () => {
        expect(
          await screen.findByText('Environment overview could not be loaded'),
        ).toBeVisible()
        expect(screen.queryByText('Administrative writes')).toBeNull()
        expect(screen.queryByText(recentEvent.resource_name)).toBeNull()
      }
      const retry = () =>
        fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
      status = 503
      retry()
      await expectWithdrawn()
      first.unmount()
      renderApp(client)
      await expectWithdrawn()
      const beforeFocus = reads
      fireEvent(window, new Event('visibilitychange'))
      await waitFor(() => expect(reads).toBeGreaterThan(beforeFocus))
      await expectWithdrawn()
      status = 200
      retry()
      expect(await screen.findByText('Administrative writes')).toBeVisible()
      expect(await screen.findByText(recentEvent.resource_name)).toBeVisible()
    },
  )

  it('rechecks an expired inventory when a sleeping tab resumes', () => {
    const refetch = vi.fn()
    const expires = pinnedNow.getTime() + 60_000
    const { result } = renderHook(() =>
      useInventoryExpiry(new Date(expires).toISOString(), refetch),
    )
    fireEvent(document, new Event('visibilitychange'))
    expect(refetch).not.toHaveBeenCalled()
    vi.mocked(Date.now).mockReturnValue(expires)
    fireEvent(document, new Event('visibilitychange'))
    expect(refetch).toHaveBeenCalledOnce()
    expect(result.current).toBe(true)
  })

  it('retains the last snapshot on transient poll errors', async () => {
    const failRefresh = renderRefreshableOverview(completeCensus)
    expect(await screen.findByText('Administrative writes')).toBeVisible()
    await failRefresh()
    expect(
      screen.getByRole('application', { name: /Daily administrative writes/ }),
    ).toBeVisible()
    expect(
      screen.getByText(/20-day total: 4 administrative writes/),
    ).toBeInTheDocument()
  })
})
