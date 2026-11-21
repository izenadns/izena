import type { ReactNode } from 'react'

import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'

import { paginationPageSizeOptions } from '@/lib/routing/table-search'
import { ListControls } from './list-controls'
import { SearchFilterBar, type SearchFilter } from './search-filter-bar'

export type PaginationBarProps = {
  summary: ReactNode
  pageSize: number
  pageSizeId: string
  onPageSizeChange: (value: number) => void
  clearFiltersDisabled: boolean
  onClearFilters: () => void
  canPrevious: boolean
  canNext: boolean
  onPrevious: () => void
  onNext: () => void
  pending?: boolean
  continuation?: ReactNode
  filters?: readonly SearchFilter[]
}

/** Shared search and pagination controls for paginated lists. */
export function PaginationBar({
  summary,
  pageSize,
  pageSizeId,
  onPageSizeChange,
  clearFiltersDisabled,
  onClearFilters,
  canPrevious,
  canNext,
  onPrevious,
  onNext,
  pending = false,
  continuation,
  filters = [],
}: PaginationBarProps) {
  return (
    <div>
      {filters.length > 0 ? <SearchFilterBar filters={filters} /> : null}
      <ListControls
        summary={summary}
        onClearFilters={onClearFilters}
        clearFiltersDisabled={clearFiltersDisabled}
      >
        <div className="flex items-center gap-2">
          <Label htmlFor={pageSizeId}>Items per page</Label>
          <Select
            value={String(pageSize)}
            onValueChange={(value) => {
              const next = Number(value)
              if (paginationPageSizeOptions.some((size) => size === next))
                onPageSizeChange(next)
            }}
          >
            <SelectTrigger id={pageSizeId} width="fit" density="compact">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {paginationPageSizeOptions.map((size) => (
                <SelectItem key={size} value={String(size)}>
                  {size}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="flex gap-2">
          <Button
            size="compact"
            variant="outline"
            disabled={!canPrevious || pending}
            onClick={onPrevious}
          >
            Previous
          </Button>
          <Button
            size="compact"
            variant="outline"
            disabled={!canNext || pending}
            onClick={onNext}
          >
            Next
          </Button>
        </div>
        {continuation}
      </ListControls>
    </div>
  )
}
