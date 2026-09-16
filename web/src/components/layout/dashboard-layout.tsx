import type { ReactNode } from 'react'

/** The overview's working surface and status rail share the full page height. */
export function DashboardLayout({
  children,
  inspector,
}: {
  children: ReactNode
  inspector: ReactNode
}) {
  return (
    <section className="page-surface grid min-h-[calc(100dvh-2.75rem)] grid-cols-1 xl:grid-cols-[minmax(0,1fr)_320px]">
      <div className="border-border min-w-0 border-b xl:border-r xl:border-b-0">
        {children}
      </div>
      <aside className="bg-surface min-w-0 [--metric-cell-padding:1rem]">
        {inspector}
      </aside>
    </section>
  )
}
