// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { CheckboxDropdown } from './checkbox-dropdown'

describe('CheckboxDropdown', () => {
  afterEach(cleanup)

  it('groups named options and reports multiple selections', () => {
    const onChange = vi.fn()
    render(
      <CheckboxDropdown
        label="Choose zones"
        options={[
          { value: 'a/example.test', label: 'example.test', group: 'Primary' },
          { value: 'b/example.test', label: 'example.test', group: 'Backup' },
        ]}
        selected={[]}
        onChange={onChange}
      />,
    )

    fireEvent.click(screen.getByText('Choose zones'))
    expect(screen.getByText('Primary')).toBeInTheDocument()
    expect(screen.getByText('Backup')).toBeInTheDocument()
    fireEvent.click(screen.getAllByLabelText('example.test')[1]!)
    expect(onChange).toHaveBeenCalledWith(['b/example.test'])
  })

  it('searches labels and groups, closes with Escape and restores trigger focus', () => {
    render(
      <CheckboxDropdown
        label="Choose zones"
        options={[
          { value: 'a', label: 'example.test', group: 'Primary' },
          { value: 'b', label: 'other.test', group: 'Backup' },
        ]}
        selected={['a']}
        onChange={vi.fn()}
      />,
    )
    const trigger = screen.getByRole('button', {
      name: 'Choose zones · 1 selected',
    })
    fireEvent.click(trigger)
    fireEvent.change(screen.getByRole('searchbox'), {
      target: { value: 'backup' },
    })
    expect(
      screen.queryByRole('checkbox', { name: 'example.test' }),
    ).not.toBeInTheDocument()
    expect(
      screen.getByRole('checkbox', { name: 'other.test' }),
    ).toBeInTheDocument()
    fireEvent.keyDown(window, { key: 'Escape' })
    expect(screen.queryByRole('searchbox')).not.toBeInTheDocument()
    expect(trigger).toHaveFocus()
    fireEvent.click(trigger)
    expect(screen.getByRole('checkbox', { name: 'example.test' })).toBeChecked()
    fireEvent.pointerDown(document.body)
    expect(screen.queryByRole('searchbox')).not.toBeInTheDocument()
  })

  it('does not open a disabled selector', () => {
    render(
      <CheckboxDropdown
        label="Choose zones"
        options={[]}
        selected={[]}
        onChange={vi.fn()}
        disabled
      />,
    )
    expect(screen.getByRole('button', { name: 'Choose zones' })).toBeDisabled()
    fireEvent.click(screen.getByRole('button', { name: 'Choose zones' }))
    expect(screen.queryByRole('searchbox')).not.toBeInTheDocument()
  })
})
