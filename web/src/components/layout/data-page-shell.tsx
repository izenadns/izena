import type { ReactNode } from 'react'

import { PageScrollArea } from '@/components/layout/page-viewport'
import { HatchSeparator } from '@/components/layout/hatch-separator'
import {
  PaginationBar,
  type PaginationBarProps,
} from '@/components/collections/pagination-bar'
import type { SearchFilter } from '@/components/collections/search-filter-bar'
import { SectionHeader } from '@/components/layout/section-header'

/** Shared fixed controls and scrollable data region for list and workbench pages. */
export function DataPageShell({
  title,
  actions,
  summary,
  notices,
  filters = [],
  pagination,
  scrollMode = 'page',
  children,
}: {
  title: ReactNode
  actions?: ReactNode
  /** Page-level band such as metrics, tabs, or another shared control. */
  summary?: ReactNode
  notices?: ReactNode
  filters?: readonly SearchFilter[]
  pagination?: Omit<PaginationBarProps, 'filters'> | undefined
  scrollMode?: 'page' | 'workbench'
  children: ReactNode
}) {
  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col">
      <SectionHeader title={title} actions={actions} />
      {summary ? (
        <div className="[--metric-cell-padding:var(--page-gutter)]">
          {summary}
        </div>
      ) : null}
      {notices}
      {pagination ? <PaginationBar {...pagination} filters={filters} /> : null}
      <PageScrollArea desktopOnly={scrollMode === 'workbench'}>
        <div className="min-w-0">{children}</div>
        <HatchSeparator />
      </PageScrollArea>
    </div>
  )
}
