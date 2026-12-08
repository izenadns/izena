// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, expect, it } from 'vite-plus/test'

import {
  ChartLegend,
  formatChartShare,
  useChartHighlight,
} from './chart-legend'
import { DonutChart } from './donut-chart'

afterEach(cleanup)

it('formats shares consistently across zero, sub-percent, near-100%, and unknown counts', () => {
  expect(formatChartShare(null, 10)).toBe('—')
  expect(formatChartShare(0, 10)).toBe('0%')
  expect(formatChartShare(0, 0)).toBe('0%')
  expect(formatChartShare(1, 500)).toBe('<1%')
  expect(formatChartShare(299, 300)).toBe('>99%')
  expect(formatChartShare(300, 300)).toBe('100%')
  expect(formatChartShare(6, 24)).toBe('25%')
})

it('restores a pinned selection after preview and clears it on Escape', () => {
  const items = [
    { key: 'ok', label: 'Succeeded', value: 3, share: '75%', color: 'green' },
    { key: 'failed', label: 'Failed', value: 1, share: '25%', color: 'red' },
  ]
  function Chart() {
    const highlight = useChartHighlight(items)
    return (
      <>
        <DonutChart
          ariaLabel="Outcomes"
          slices={items}
          activeKey={highlight.activeKey}
          onActiveChange={highlight.setPreviewKey}
          centerValue={highlight.active?.value ?? 4}
          centerCaption={highlight.active?.label ?? 'Total'}
          renderTooltip={(item) => item.label}
        />
        <ChartLegend highlight={highlight} />
      </>
    )
  }
  render(<Chart />)
  const chart = screen.getByRole('img', { name: 'Outcomes' })
  const failed = screen.getByRole('button', { name: /Failed/ })
  const succeeded = screen.getByRole('button', { name: /Succeeded/ })
  fireEvent.mouseEnter(failed)
  expect(chart).toHaveTextContent('Failed')
  expect(failed).toHaveAttribute('aria-pressed', 'false')
  fireEvent.click(failed)
  fireEvent.mouseLeave(failed)
  expect(failed).toHaveAttribute('aria-pressed', 'true')
  fireEvent.focus(succeeded)
  expect(chart).toHaveTextContent('Succeeded')
  fireEvent.blur(succeeded)
  expect(chart).toHaveTextContent('Failed')
  fireEvent.focus(failed)
  fireEvent.keyDown(failed, { key: 'Escape' })
  expect(failed).toHaveAttribute('aria-pressed', 'false')
  expect(chart).toHaveTextContent('Total')
})
