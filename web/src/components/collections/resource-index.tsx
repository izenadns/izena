import { Children, type ReactElement, type ReactNode } from 'react'
import { StatusIndicator } from '@/components/feedback/status-mark'
import type { StatusTone } from '@/components/feedback/status-tone'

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

type MetadataItem = string | number | ReactElement | null

/** Shared three-line row for workbench resource indexes. */
export function ResourceIndexItem({
  title,
  status,
  metadata,
  detail,
  selected = false,
  onClick,
}: {
  title: ReactNode
  status: { tone: StatusTone; label: string }
  metadata: readonly [MetadataItem?, MetadataItem?, MetadataItem?]
  detail: ReactNode
  selected?: boolean
  onClick: () => void
}) {
  const items = metadata.filter((item) => item != null)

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
        <StatusIndicator tone={status.tone} label={status.label} />
      </span>
      <span
        data-slot="resource-index-metadata"
        className={`text-text-muted mt-1.5 gap-2 text-[10px] font-medium tracking-[0.1em] uppercase ${items.length === 3 ? 'grid grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]' : 'flex justify-between'}`}
      >
        {Children.map(items, (item) => (
          <span className="truncate text-center first:text-left last:not-first:text-right">
            {item}
          </span>
        ))}
      </span>
      <span className="text-text-faint mt-1 block truncate text-[10px]">
        {detail}
      </span>
    </button>
  )
}
