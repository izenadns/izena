import { Button } from '@/components/ui/button'
import type { ZonePagination } from '../hooks/use-zone-pages'

export function ZonePageControl({
  pagination,
  disabled = false,
}: {
  pagination: ZonePagination
  disabled?: boolean
}) {
  if (!pagination.hasMore) return null

  return (
    <div className="flex flex-wrap items-center gap-2">
      {pagination.error ? (
        <p role="alert" className="field-error">
          More zones could not be loaded.
        </p>
      ) : null}
      <Button
        type="button"
        variant="outline"
        disabled={disabled || pagination.pending}
        onClick={pagination.loadMore}
      >
        {pagination.pending
          ? 'Loading more zones…'
          : pagination.error
            ? 'Retry loading more zones'
            : 'Load more zones'}
      </Button>
      {pagination.error && pagination.restart ? (
        <Button
          type="button"
          variant="outline"
          disabled={disabled || pagination.pending}
          onClick={pagination.restart}
        >
          Refresh zone list
        </Button>
      ) : null}
    </div>
  )
}
