import type { ReactNode } from 'react'

/** Keep controls fixed when the viewport can still provide a useful data area. */
export function PageViewport({ children }: { children: ReactNode }) {
  return (
    <section className="page-surface data-page-viewport flex min-h-0 flex-col">
      {children}
    </section>
  )
}

/** Scrollport for page data that stays below fixed page controls. */
export function PageScrollArea({
  children,
  desktopOnly = false,
}: {
  children: ReactNode
  desktopOnly?: boolean
}) {
  return (
    <div
      className={`min-w-0 overflow-x-auto ${desktopOnly ? 'data-page-workbench-scroll' : 'data-page-scroll'}`}
    >
      {children}
    </div>
  )
}
