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
        label="Choose members"
        options={[
          { value: 'a/Alex', label: 'Alex', group: 'Primary' },
          { value: 'b/Alex', label: 'Alex', group: 'Backup' },
        ]}
        selected={[]}
        onChange={onChange}
      />,
    )

    fireEvent.click(screen.getByText('Choose members'))
    expect(screen.getByText('Primary')).toBeInTheDocument()
    expect(screen.getByText('Backup')).toBeInTheDocument()
    fireEvent.click(screen.getAllByLabelText('Alex')[1]!)
    expect(onChange).toHaveBeenCalledWith(['b/Alex'])
  })

  it('searches labels and groups, closes with Escape and restores trigger focus', () => {
    render(
      <CheckboxDropdown
        label="Choose members"
        options={[
          { value: 'a', label: 'Alex', group: 'Primary' },
          { value: 'b', label: 'Morgan', group: 'Backup' },
        ]}
        selected={['a']}
        onChange={vi.fn()}
      />,
    )
    const trigger = screen.getByRole('button', {
      name: 'Choose members · 1 selected',
    })
    fireEvent.click(trigger)
    fireEvent.change(screen.getByRole('searchbox'), {
      target: { value: 'backup' },
    })
    expect(
      screen.queryByRole('checkbox', { name: 'Alex' }),
    ).not.toBeInTheDocument()
    expect(screen.getByRole('checkbox', { name: 'Morgan' })).toBeInTheDocument()
    fireEvent.keyDown(window, { key: 'Escape' })
    expect(screen.queryByRole('searchbox')).not.toBeInTheDocument()
    expect(trigger).toHaveFocus()
    fireEvent.click(trigger)
    expect(screen.getByRole('checkbox', { name: 'Alex' })).toBeChecked()
    fireEvent.pointerDown(document.body)
    expect(screen.queryByRole('searchbox')).not.toBeInTheDocument()
  })

  it('does not open a disabled selector', () => {
    render(
      <CheckboxDropdown
        label="Choose members"
        options={[]}
        selected={[]}
        onChange={vi.fn()}
        disabled
      />,
    )
    expect(
      screen.getByRole('button', { name: 'Choose members' }),
    ).toBeDisabled()
    fireEvent.click(screen.getByRole('button', { name: 'Choose members' }))
    expect(screen.queryByRole('searchbox')).not.toBeInTheDocument()
  })
})
