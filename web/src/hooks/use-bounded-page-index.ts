import { useEffect } from 'react'

export function useBoundedPageIndex(
  pageIndex: number,
  pageCount: number,
  ready: boolean,
  onSearchChange: (patch: { page: number }) => void,
) {
  const current = Math.min(pageIndex, Math.max(0, pageCount - 1))
  useEffect(() => {
    if (ready && current !== pageIndex) onSearchChange({ page: current + 1 })
  }, [ready, current, pageIndex, onSearchChange])
  return current
}
