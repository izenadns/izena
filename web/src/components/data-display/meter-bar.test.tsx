// @vitest-environment jsdom

import { cleanup, render } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it } from 'vite-plus/test'

import { MeterBar } from './meter-bar'

afterEach(cleanup)

describe('MeterBar', () => {
  it('renders a hatched track for unknown null values rather than a zero bar', () => {
    const { container } = render(<MeterBar value={null} max={10} />)
    const track = container.firstElementChild
    expect(track).toHaveClass('hatch')
    expect(track?.children).toHaveLength(0)
  })

  it('renders an empty track for zero and clamps positive ratios to 100%', () => {
    const { container, rerender } = render(<MeterBar value={0} max={10} />)
    expect(container.firstElementChild?.children).toHaveLength(0)

    rerender(<MeterBar value={15} max={10} tone="warning" />)
    const fill = container.firstElementChild?.firstElementChild
    expect(fill).toHaveClass('bg-warning')
    expect(fill).toHaveStyle({ width: '100%' })
  })
})
