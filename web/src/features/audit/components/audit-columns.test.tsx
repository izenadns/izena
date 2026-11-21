// @vitest-environment jsdom
import { cleanup, render, screen, within } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it } from 'vite-plus/test'
import type { AuditEvent } from '../api'
import { useTable } from '@tanstack/react-table'
import { DataTable } from '@/components/collections/data-table'
import { auditColumns, auditTableFeatures } from './audit-columns'

function AuditEventRow({ event }: { event: AuditEvent }) {
  const table = useTable({
    features: auditTableFeatures,
    data: [event],
    columns: auditColumns,
  })
  return <DataTable table={table} scrollParent sticky />
}

const event: AuditEvent = {
  id: 'event-id',
  request_id: 'request-id',
  environment_id: 'environment-id',
  actor_kind: 'user',
  actor_id: 'actor-id',
  actor_name: 'Avery',
  actor_email: 'avery@example.test',
  action: 'zone.update',
  resource_type: 'zone',
  resource_id: 'example.test.',
  status: 'failed',
  error_code: 'dns_provider_validation',
  created_at: '2026-01-01T00:00:00Z',
  details: { review_note: 'Historical context' },
}
afterEach(cleanup)
describe('shared audit event presentation', () => {
  it('keeps failures visible while technical details start collapsed', () => {
    const { container } = render(<AuditEventRow event={event} />)
    expect(screen.getByText('Avery')).toBeVisible()
    expect(screen.getByText('avery@example.test')).toBeVisible()
    expect(
      screen.getByText('The DNS provider rejected the request'),
    ).toBeVisible()
    expect(container.querySelector('details')).not.toHaveAttribute('open')
    expect(screen.getByText('Historical context')).not.toBeVisible()
    expect(screen.getByText('actor-id')).not.toBeVisible()
  })
  it('uses machine keys for visible context and one remaining detail flow', () => {
    const { container } = render(
      <AuditEventRow
        event={{
          ...event,
          environment_name: 'Default',
          server_name: 'Primary',
          resource_name: 'Primary',
          details: {
            ...event.details,
            environment_name: 'Default',
            server_name: 'Primary',
            zone_name: 'example.test.',
            resource_type: event.resource_type,
            resource_name: 'Primary',
          },
        }}
      />,
    )
    const details = container.querySelector('details')!
    for (const key of [
      'environment_name',
      'server_name',
      'zone_name',
      'resource_type',
      'resource_name',
    ]) {
      expect(screen.getByText(key)).toBeVisible()
      expect(within(details).queryByText(key)).toBeNull()
    }
    for (const value of ['event-id', 'actor-id', 'Historical context'])
      expect(within(details).getByText(value)).not.toBeVisible()
    expect(screen.queryByText('Server / Resource')).toBeNull()
  })
  it('keeps ID fallbacks under their original field names', () => {
    const { container } = render(<AuditEventRow event={event} />)
    expect(screen.getByText('environment_id')).toBeVisible()
    expect(screen.getByText('resource_id')).toBeVisible()
    expect(screen.queryByText('environment_name')).toBeNull()
    expect(
      within(container.querySelector('details')!).queryByText('resource_id'),
    ).toBeNull()
  })
})
