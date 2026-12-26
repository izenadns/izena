import type { ReactNode } from 'react'

export function WorkbenchViewport({ children }: { children: ReactNode }) {
  return (
    <section className="page-surface workbench-viewport">{children}</section>
  )
}

/** Shared three-pane frame for workbenches with an index and inspector. */
export function WorkbenchLayout({ children }: { children: ReactNode }) {
  return (
    <div className="workbench-layout grid grid-cols-1 lg:grid-cols-[300px_minmax(0,1fr)_260px]">
      {children}
    </div>
  )
}

export function WorkbenchMain({
  children,
  layout = 'standard',
  surface = 'default',
}: {
  children: ReactNode
  layout?: 'standard' | 'span-inspector'
  surface?: 'default' | 'canvas'
}) {
  return (
    <div
      className={`workbench-main border-border min-w-0 border-b lg:flex lg:flex-col lg:border-r lg:border-b-0 ${layout === 'span-inspector' ? 'lg:col-span-2' : ''} ${surface === 'canvas' ? 'bg-background' : ''}`}
    >
      {children}
    </div>
  )
}

export function WorkbenchInspector({ children }: { children: ReactNode }) {
  return <aside className="workbench-pane bg-surface">{children}</aside>
}
