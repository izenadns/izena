import type { ReactNode } from 'react'

/** Shared shell for searchable resource indexes in operational workbenches. */
export function ResourceIndex({
  children,
  controls,
  footer,
  label,
}: {
  children?: ReactNode
  controls?: ReactNode
  footer?: ReactNode
  label: string
}) {
  return (
    <nav
      aria-label={label}
      className="workbench-pane border-border bg-surface border-b lg:border-r lg:border-b-0"
    >
      {controls ? (
        <div className="workbench-index-controls border-border bg-surface border-b px-4 py-3">
          {controls}
        </div>
      ) : null}
      {children}
      {footer ? <div className="px-4 py-3">{footer}</div> : null}
    </nav>
  )
}

/** Shared resource row, including its primary-title typography. */
export function ResourceIndexItem({
  title,
  indicator,
  children,
  selected = false,
  onClick,
}: {
  title: ReactNode
  indicator?: ReactNode
  children: ReactNode
  selected?: boolean
  onClick: () => void
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={selected}
      className={`border-border relative block w-full border-b px-4 py-3 text-left transition-colors ${selected ? 'bg-background' : 'hover:bg-surface-muted'}`}
    >
      {selected ? (
        <span className="bg-primary absolute top-0 bottom-0 left-0 w-[3px]" />
      ) : null}
      <span className="flex min-w-0 items-center justify-between gap-2">
        <span
          className={`font-display truncate text-[12px] font-medium ${selected ? 'text-primary-deep' : 'text-foreground'}`}
        >
          {title}
        </span>
        {indicator}
      </span>
      {children}
    </button>
  )
}
