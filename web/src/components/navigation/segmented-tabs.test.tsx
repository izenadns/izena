// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { SegmentedTabs } from './segmented-tabs'

afterEach(cleanup)

describe('SegmentedTabs', () => {
  it('exposes a tablist and supports roving keyboard navigation', () => {
    const onChange = vi.fn()
    render(
      <SegmentedTabs
        id="identity-types"
        ariaLabel="Identity types"
        options={[
          { id: 'users', label: 'Users', count: 2 },
          { id: 'groups', label: 'Groups', count: 1 },
        ]}
        value="users"
        onChange={onChange}
      />,
    )

    const tabs = screen.getAllByRole('tab')
    expect(
      screen.getByRole('tablist', { name: 'Identity types' }),
    ).toBeVisible()
    expect(tabs[0]).toHaveAttribute('aria-selected', 'true')
    expect(tabs[0]).toHaveAttribute('id', 'identity-types-users-tab')
    expect(tabs[0]).toHaveAttribute('aria-controls', 'identity-types-panel')
    expect(tabs[1]).toHaveAttribute('tabindex', '-1')

    fireEvent.keyDown(tabs[0]!, { key: 'ArrowRight' })
    expect(onChange).toHaveBeenCalledWith('groups')
    expect(tabs[1]).toHaveFocus()

    fireEvent.keyDown(tabs[1]!, { key: 'ArrowRight' })
    expect(onChange).toHaveBeenLastCalledWith('users')
    expect(tabs[0]).toHaveFocus()

    fireEvent.keyDown(tabs[0]!, { key: 'End' })
    expect(tabs[1]).toHaveFocus()
    fireEvent.keyDown(tabs[1]!, { key: 'Home' })
    expect(tabs[0]).toHaveFocus()
  })

  it('leaves vertical arrow keys available for page scrolling', () => {
    const onChange = vi.fn()
    render(
      <SegmentedTabs
        id="access-views"
        ariaLabel="Access views"
        options={[
          { id: 'grants', label: 'Grants' },
          { id: 'role-model', label: 'Role model' },
        ]}
        value="grants"
        onChange={onChange}
      />,
    )

    const tab = screen.getByRole('tab', { name: 'Grants' })
    for (const key of ['ArrowUp', 'ArrowDown']) {
      expect(fireEvent.keyDown(tab, { key })).toBe(true)
    }
    expect(onChange).not.toHaveBeenCalled()
  })
})
