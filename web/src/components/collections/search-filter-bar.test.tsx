// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { SearchFilterBar } from './search-filter-bar'

afterEach(cleanup)

describe('shared filter availability', () => {
  it('clears sidebar filters when a handler is supplied', () => {
    const onClear = vi.fn()
    render(
      <SearchFilterBar
        layout="sidebar"
        filters={[]}
        onClearFilters={onClear}
      />,
    )
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    expect(onClear).toHaveBeenCalledOnce()
  })
  for (const layout of ['cards', 'sidebar'] as const) {
    it(`disables unavailable filters without changing the ${layout} layout`, () => {
      const { rerender } = render(
        <SearchFilterBar
          layout={layout}
          filters={[
            {
              id: 'search',
              label: 'Search',
              type: 'text',
              value: '',
              disabled: true,
              onValueChange: vi.fn(),
            },
            {
              id: 'actor',
              label: 'Actor',
              type: 'select',
              value: 'all',
              options: [{ value: 'all', label: 'All actors' }],
              disabled: true,
              onValueChange: vi.fn(),
            },
          ]}
        />,
      )
      expect(screen.getByRole('searchbox', { name: 'Search' })).toBeDisabled()
      expect(screen.getByRole('combobox', { name: 'Actor' })).toBeDisabled()
      rerender(
        <SearchFilterBar
          layout={layout}
          filters={[
            {
              id: 'actor',
              label: 'Actor',
              type: 'select',
              value: 'all',
              options: [{ value: 'all', label: 'All actors' }],
              onValueChange: vi.fn(),
            },
          ]}
        />,
      )
      expect(screen.getByRole('combobox', { name: 'Actor' })).toBeEnabled()
    })
  }
})
