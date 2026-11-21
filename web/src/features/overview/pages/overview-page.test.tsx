// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen, within } from '@testing-library/react'
import type { AnchorHTMLAttributes, ReactNode } from 'react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { OverviewPage } from '@/features/overview/pages/overview-page'

vi.mock('@tanstack/react-router', () => ({
  Link: ({
    children,
    ...props
  }: { children: ReactNode } & Record<string, unknown>) => (
    <a
      {...(props as AnchorHTMLAttributes<HTMLAnchorElement>)}
      href={typeof props.to === 'string' ? props.to : undefined}
    >
      {children}
    </a>
  ),
}))

const environment = {
  id: '11111111-1111-4111-8111-111111111111',
  name: 'Production',
  role: 'owner' as const,
}
const server = {
  id: '22222222-2222-4222-8222-222222222222',
  environment_id: environment.id,
  name: 'Primary PowerDNS',
  provider: 'powerdns-authoritative',
  provider_name: 'PowerDNS Authoritative',
  settings: {
    base_url: 'https://pdns.example.test/api/v1',
    server_id: 'localhost',
  },
  credential_configured: true,
  configured_fields: ['base_url', 'server_id', 'api_key'],
  discovered_daemon_type: 'authoritative',
  discovered_version: '4.9.3',
  last_test_status: 'passed' as const,
  last_test_code: null,
  last_tested_at: '2026-09-14T10:00:00Z',
  created_at: '2026-09-01T10:00:00Z',
  updated_at: '2026-09-14T10:00:00Z',
}
const zone = {
  id: 'example.test.',
  name: 'example.test.',
  kind: 'native' as const,
  serial: 2026091401,
  rrsets: [],
  dnssec: true,
}

function response(data: unknown) {
  return Response.json(data, { status: 200 })
}

function renderApp() {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
    },
  })

  return render(
    <QueryClientProvider client={queryClient}>
      <OverviewPage />
    </QueryClientProvider>,
  )
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('OverviewPage', () => {
  it('renders live environment, connection, and status rail data', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(((path: string) => {
      path = new URL(path, 'https://izena.test').pathname

      if (path === '/api/v1/environments')
        return Promise.resolve(
          response({ items: [environment], total: 1, limit: 100, offset: 0 }),
        ) as never

      if (path === '/api/v1/session')
        return Promise.resolve(
          response({
            user_id: '33333333-3333-4333-8333-333333333333',
            email: 'operator@example.test',
            display_name: 'Operator',
            identity_provider: 'local',
            password_change_required: false,
            password_policy: { min_length: 12, max_length: 128 },
            csrf_token: 'csrf-test',
          }),
        ) as never
      if (path === '/api/v1/system/capabilities')
        return Promise.resolve(response({ is_system_admin: false })) as never
      if (/^\/api\/v1\/environments\/[^/]+\/servers$/.test(path))
        return Promise.resolve(
          response({ items: [server], total: 1, limit: 100, offset: 0 }),
        ) as never
      if (/^\/api\/v1\/environments\/[^/]+\/servers\/[^/]+\/zones$/.test(path))
        return Promise.resolve(response({ items: [zone] })) as never
      if (/^\/api\/v1\/environments\/[^/]+\/audit-events$/.test(path))
        return Promise.resolve(
          response({
            items: [
              {
                id: '44444444-4444-4444-8444-444444444444',
                environment_id: environment.id,
                actor_kind: 'user',
                actor_id: '33333333-3333-4333-8333-333333333333',
                action: 'zones.read',
                resource_type: 'zone',
                resource_id: zone.id,
                server_id: server.id,
                zone_id: zone.id,
                status: 'succeeded',
                request_id: 'request-1',
                details: {},
                created_at: '2026-09-14T10:00:00Z',
                completed_at: '2026-09-14T10:00:01Z',
              },
            ],
            next_cursor: null,
          }),
        ) as never
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    renderApp()

    expect(screen.getByRole('status')).toHaveTextContent(
      'Loading environment overview…',
    )
    expect(
      await screen.findByRole('heading', { name: 'Production' }),
    ).toBeInTheDocument()
    expect(screen.getAllByText('Primary PowerDNS').length).toBeGreaterThan(0)
    expect(screen.getByText('Authoritative zones')).toBeInTheDocument()
    expect(screen.queryByText('0 records')).not.toBeInTheDocument()
    expect(await screen.findByText('100%')).toBeInTheDocument()
    expect(globalThis.fetch).not.toHaveBeenCalledWith(
      expect.stringMatching(/\/dnssec(?:\?|$)/),
      expect.anything(),
    )
    expect(screen.getByText('zones.read')).toBeInTheDocument()
    expect(screen.getAllByText('Reachable')).toHaveLength(1)
    expect(screen.getAllByRole('link', { name: 'View audit' })).toHaveLength(1)
    expect(
      screen.getByRole('link', { name: 'Open DNS workbench' }),
    ).toHaveAttribute('to', '/environments/$environmentId/zones')
    expect(screen.queryByText(/Administrative writes/)).not.toBeInTheDocument()
    expect(
      screen.queryByText('Zones by configured server'),
    ).not.toBeInTheDocument()
    expect(screen.queryByText('Needs attention')).not.toBeInTheDocument()
  })

  it('shows an unavailable state when servers cannot be read', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(((path: string) => {
      path = new URL(path, 'https://izena.test').pathname

      if (path === '/api/v1/environments')
        return Promise.resolve(
          response({ items: [environment], total: 1, limit: 100, offset: 0 }),
        ) as never

      if (path === '/api/v1/session')
        return Promise.resolve(response({})) as never
      if (/^\/api\/v1\/environments\/[^/]+\/servers$/.test(path))
        return Promise.resolve(
          Response.json(
            { message: 'server service unavailable' },
            { status: 503 },
          ),
        ) as never
      if (/^\/api\/v1\/environments\/[^/]+\/audit-events$/.test(path))
        return Promise.resolve(
          response({ items: [], next_cursor: null }),
        ) as never
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    renderApp()

    expect(
      await screen.findByText('Environment overview could not be loaded'),
    ).toBeInTheDocument()
  })

  it('shows an empty state when the catalog has no environments', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(((path: string) => {
      path = new URL(path, 'https://izena.test').pathname

      if (path === '/api/v1/environments')
        return Promise.resolve(
          response({ items: [], total: 0, limit: 100, offset: 0 }),
        ) as never

      if (path === '/api/v1/session')
        return Promise.resolve(
          response({
            password_change_required: false,
          }),
        ) as never
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    renderApp()

    expect(await screen.findByText('No environment access')).toBeInTheDocument()
    expect(
      screen.getByText(
        'Ask an administrator to grant you access to an environment.',
      ),
    ).toBeInTheDocument()
  })
  it.each(['owner', 'viewer'] as const)(
    'uses the shared no-server surface for a %s',
    async (role) => {
      vi.spyOn(globalThis, 'fetch').mockImplementation(((path: string) => {
        path = new URL(path, 'https://izena.test').pathname

        if (path === '/api/v1/environments')
          return Promise.resolve(
            response({
              items: [{ ...environment, role }],
              total: 1,
              limit: 100,
              offset: 0,
            }),
          ) as never

        if (path === '/api/v1/session')
          return Promise.resolve(
            response({
              password_change_required: false,
            }),
          ) as never
        if (/^\/api\/v1\/environments\/[^/]+\/servers$/.test(path))
          return Promise.resolve(
            response({ items: [], total: 0, limit: 100, offset: 0 }),
          ) as never
        if (/^\/api\/v1\/environments\/[^/]+\/audit-events$/.test(path))
          return Promise.resolve(
            response({ items: [], next_cursor: null }),
          ) as never
        throw new Error(`unexpected GET ${path}`)
      }) as never)
      renderApp()
      expect(
        await screen.findByRole('heading', {
          name: 'No DNS connections configured',
        }),
      ).toBeInTheDocument()
      if (role === 'owner')
        expect(
          screen.getByRole('link', { name: 'Configure server' }),
        ).toBeInTheDocument()
      else
        expect(
          screen.queryByRole('link', { name: 'Configure server' }),
        ).not.toBeInTheDocument()
      expect(screen.queryByText('Authoritative zones')).not.toBeInTheDocument()
    },
  )

  it.each([
    { source: 'sampled connections', serverCount: 12, cursor: undefined },
    { source: 'incomplete zone pages', serverCount: 1, cursor: 'next' },
  ])(
    'does not present $source as complete environment totals',
    async ({ serverCount, cursor }) => {
      const sampled = Array.from({ length: serverCount }, (_, index) => ({
        ...server,
        id: `22222222-2222-4222-8222-${String(index).padStart(12, '0')}`,
        name: `Connection ${index}`,
      }))
      vi.spyOn(globalThis, 'fetch').mockImplementation(((path: string) => {
        const requestUrl = new URL(path, 'https://izena.test')
        path = requestUrl.pathname

        if (path === '/api/v1/environments')
          return Promise.resolve(
            response({ items: [environment], total: 1, limit: 100, offset: 0 }),
          ) as never

        if (path === '/api/v1/session')
          return Promise.resolve(
            response({
              password_change_required: false,
            }),
          ) as never
        if (/^\/api\/v1\/environments\/[^/]+\/servers$/.test(path))
          return Promise.resolve(
            response({
              items: sampled.slice(
                0,
                Number(requestUrl.searchParams.get('limit')),
              ),
              total: sampled.length,
              limit: Number(requestUrl.searchParams.get('limit')),
              offset: 0,
            }),
          ) as never
        if (
          /^\/api\/v1\/environments\/[^/]+\/servers\/[^/]+\/zones$/.test(path)
        )
          return Promise.resolve(
            response({ items: [zone], next_cursor: cursor }),
          ) as never
        if (/^\/api\/v1\/environments\/[^/]+\/audit-events$/.test(path))
          return Promise.resolve(
            response({ items: [], next_cursor: null }),
          ) as never
        throw new Error(`unexpected GET ${path}`)
      }) as never)
      renderApp()
      if (serverCount > 10)
        expect(
          await screen.findByText('10 of 12 shown · 10 reachable'),
        ).toBeInTheDocument()
      else await screen.findByRole('heading', { name: 'Production' })
      expect(
        screen.getByText('Authoritative zones').parentElement,
      ).toHaveTextContent('—')
      expect(
        screen.getByText('DNSSEC configured').parentElement,
      ).toHaveTextContent('—')
      expect(
        within(screen.getByRole('complementary')).getByText(
          'Configured servers',
        ).parentElement,
      ).toHaveTextContent(String(serverCount))
      expect(screen.queryByText('Connection 10')).not.toBeInTheDocument()
      expect(globalThis.fetch).not.toHaveBeenCalledWith(
        expect.stringMatching(/\/dnssec(?:\?|$)/),
        expect.anything(),
      )
      expect(globalThis.fetch).not.toHaveBeenCalledWith(
        expect.stringMatching(/\/zones\?cursor=/),
        expect.anything(),
      )
    },
  )
})
