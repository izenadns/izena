import { expect, it } from 'vite-plus/test'
import { computeEvenAxisMax } from './bar-chart'

it('keeps integral half-axis ticks without clipping the largest bar', () => {
  expect(computeEvenAxisMax(0)).toBe(4)
  expect(computeEvenAxisMax(1)).toBe(2)
  expect(computeEvenAxisMax(5)).toBe(6)
  expect(computeEvenAxisMax(8)).toBe(8)
})
