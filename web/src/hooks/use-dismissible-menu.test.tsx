// @vitest-environment jsdom
import { useState } from 'react'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { useDismissibleMenu } from './use-dismissible-menu'

afterEach(cleanup)

function Menu() {
  const [open, setOpen] = useState(true)
  const { containerRef, triggerRef, onBlur } = useDismissibleMenu(open, setOpen)
  return (
    <div>
      <div ref={containerRef} onBlur={onBlur}>
        <button ref={triggerRef} onClick={() => setOpen(true)}>
          Open menu
        </button>
        {open ? <button>Menu item</button> : null}
      </div>
      <button>Outside</button>
    </div>
  )
}

describe('useDismissibleMenu', () => {
  it('consumes the first Escape before a parent modal and restores trigger focus', () => {
    const parentEscape = vi.fn()
    document.addEventListener('keydown', parentEscape, true)
    try {
      render(<Menu />)
      const item = screen.getByRole('button', { name: 'Menu item' })
      item.focus()
      const event = new KeyboardEvent('keydown', {
        key: 'Escape',
        bubbles: true,
        cancelable: true,
      })
      fireEvent(item, event)
      expect(event.defaultPrevented).toBe(true)
      expect(parentEscape).not.toHaveBeenCalled()
      expect(screen.queryByRole('button', { name: 'Menu item' })).toBeNull()
      expect(document.activeElement).toBe(
        screen.getByRole('button', { name: 'Open menu' }),
      )
      fireEvent.keyDown(document.activeElement!, { key: 'Escape' })
      expect(parentEscape).toHaveBeenCalledOnce()
    } finally {
      document.removeEventListener('keydown', parentEscape, true)
    }
  })

  it('preserves inside pointers and dismisses on an outside pointer', () => {
    render(<Menu />)
    fireEvent.pointerDown(screen.getByRole('button', { name: 'Menu item' }))
    expect(screen.getByRole('button', { name: 'Menu item' })).toBeDefined()
    fireEvent.pointerDown(screen.getByRole('button', { name: 'Outside' }))
    expect(screen.queryByRole('button', { name: 'Menu item' })).toBeNull()
  })

  it('keeps focus transfers inside and closes on blur without a destination', () => {
    render(<Menu />)
    const item = screen.getByRole('button', { name: 'Menu item' })
    fireEvent.blur(item, {
      relatedTarget: screen.getByRole('button', { name: 'Open menu' }),
    })
    expect(screen.getByRole('button', { name: 'Menu item' })).toBe(item)
    fireEvent.blur(item, { relatedTarget: null })
    expect(screen.queryByRole('button', { name: 'Menu item' })).toBeNull()
  })

  it('leaves other keys available to menu items and parent interactions', () => {
    render(<Menu />)
    const event = new KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
    })
    fireEvent(screen.getByRole('button', { name: 'Menu item' }), event)
    expect(event.defaultPrevented).toBe(false)
    expect(screen.getByRole('button', { name: 'Menu item' })).toBeDefined()
  })
})
