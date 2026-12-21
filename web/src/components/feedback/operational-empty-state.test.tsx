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
        title="No groups configured"
        description="Create a group to continue."
        blocked="Only administrators can create groups."
        steps={[
          { label: 'Create group', detail: 'Enter a name.' },
          {
            label: 'Add members',
            detail: 'Choose members from the directory.',
          },
        ]}
        actions={<button type="button">Create group</button>}
      />,
    )

    expect(
      screen.getByRole('heading', { name: 'No groups configured' }),
    ).toBeVisible()
    expect(screen.getByText('blocked')).toBeVisible()
    expect(screen.getByRole('list')).toBeVisible()
    expect(screen.getAllByRole('listitem')).toHaveLength(2)
    expect(screen.getByRole('button', { name: 'Create group' })).toBeVisible()
  })
})
