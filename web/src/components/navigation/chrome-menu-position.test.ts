import { describe, expect, it } from 'vite-plus/test'

import { chromeMenuPosition } from './chrome-menu-position'

const bounds = { left: 8, right: 1272, top: 0, bottom: 800 }

describe('chromeMenuPosition', () => {
  it('aligns the header menu to the right and opens directly below its trigger', () => {
    expect(
      chromeMenuPosition({
        anchor: { left: 1000, right: 1200, top: 0, bottom: 44 },
        bounds,
        height: 150,
      }),
    ).toEqual({ left: 970, top: 44, maxHeight: 756, hidden: false })
  })

  it('opens above a low trigger and caps a long list to that space', () => {
    expect(
      chromeMenuPosition({
        anchor: { left: 300, right: 700, top: 620, bottom: 664 },
        bounds: { left: 280, right: 720, top: 90, bottom: 740 },
        height: 1200,
      }),
    ).toEqual({ left: 470, top: 90, maxHeight: 530, hidden: false })
  })

  it('keeps a short list below when it fits, even if there is more room above', () => {
    expect(
      chromeMenuPosition({
        anchor: { left: 30, right: 200, top: 600, bottom: 644 },
        bounds,
        height: 100,
      }),
    ).toMatchObject({ left: 8, top: 644, maxHeight: 156, hidden: false })
  })

  it('keeps the panel inside a narrow visible viewport', () => {
    expect(
      chromeMenuPosition({
        anchor: { left: 20, right: 300, top: 80, bottom: 124 },
        bounds: { left: 40, right: 220, top: 60, bottom: 400 },
        height: 100,
      }),
    ).toMatchObject({ left: 40, top: 124, hidden: false })
  })

  it('hides a menu whose trigger is outside the visible viewport', () => {
    expect(
      chromeMenuPosition({
        anchor: { left: 20, right: 300, top: 0, bottom: 44 },
        bounds: { left: 8, right: 367, top: 100, bottom: 600 },
        height: 100,
      }).hidden,
    ).toBe(true)
  })

  it('hides the panel when the viewport has no usable region', () => {
    expect(
      chromeMenuPosition({
        anchor: { left: 20, right: 300, top: 0, bottom: 44 },
        bounds: { left: 400, right: 200, top: 100, bottom: 40 },
        height: 100,
      }),
    ).toMatchObject({ maxHeight: 0, hidden: true })
  })
})
