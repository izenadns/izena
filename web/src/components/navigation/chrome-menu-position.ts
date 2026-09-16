type Rect = { left: number; right: number; top: number; bottom: number }

/** Coordinates are viewport-relative; the panel converts them to its containing block. */
export function chromeMenuPosition({
  anchor,
  bounds,
  height,
}: {
  anchor: Rect
  bounds: Rect
  height: number
}) {
  const width = Math.max(0, Math.min(230, bounds.right - bounds.left))
  const below = Math.max(0, bounds.bottom - anchor.bottom)
  const above = Math.max(0, anchor.top - bounds.top)
  const upwards = below < height && above > below
  const maxHeight = upwards ? above : below
  const left = Math.max(
    bounds.left,
    Math.min(anchor.right - width, bounds.right - width),
  )

  return {
    left,
    top: upwards ? anchor.top - Math.min(height, maxHeight) : anchor.bottom,
    maxHeight,
    hidden:
      width === 0 ||
      maxHeight === 0 ||
      anchor.bottom <= bounds.top ||
      anchor.top >= bounds.bottom ||
      anchor.right <= bounds.left ||
      anchor.left >= bounds.right,
  }
}
