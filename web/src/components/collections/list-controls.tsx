import type { ReactNode } from 'react'

/** One summary and clear-filter band for paginated and bounded result lists. */
export function ListControls({
  summary,
  onClearFilters,
  clearFiltersDisabled,
  children,
}: {
  summary: ReactNode
  onClearFilters: () => void
  clearFiltersDisabled: boolean
  children?: ReactNode
}) {
  return (
    <div className="border-border px-page-gutter flex flex-wrap items-center justify-between gap-3 border-b py-2">
      <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-2">
        <span className="secondary-note-compact">{summary}</span>
        <button
          type="button"
          className="label hover:text-foreground disabled:text-text-faint"
          onClick={onClearFilters}
          disabled={clearFiltersDisabled}
        >
          Clear filters
        </button>
      </div>
      {children ? (
        <div className="ml-auto flex flex-wrap items-center justify-end gap-3">
          {children}
        </div>
      ) : null}
    </div>
  )
}
