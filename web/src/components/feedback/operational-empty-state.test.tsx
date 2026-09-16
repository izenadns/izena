// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it } from 'vite-plus/test'

import { OperationalEmptyState } from './operational-empty-state'

afterEach(cleanup)

describe('OperationalEmptyState', () => {
  it('keeps the operational guide structure shared across resources', () => {
    render(
      <OperationalEmptyState
        title="No connections configured"
        description="Connect PowerDNS to continue."
        blocked="Only administrators can configure connections."
        steps={[
          { label: 'Configure server', detail: 'Enter the API URL.' },
          { label: 'Create a zone', detail: 'Set the zone nameservers.' },
        ]}
        actions={<button type="button">Configure server</button>}
      />,
    )

    expect(
      screen.getByRole('heading', { name: 'No connections configured' }),
    ).toBeVisible()
    expect(screen.getByText('blocked')).toBeVisible()
    expect(screen.getByRole('list')).toBeVisible()
    expect(screen.getAllByRole('listitem')).toHaveLength(2)
    expect(
      screen.getByRole('button', { name: 'Configure server' }),
    ).toBeVisible()
  })
})
