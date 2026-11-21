import { Button } from '@/components/ui/button'
import type { useAuthorizedZoneCatalog } from '../hooks/use-authorized-zone-catalog'
import { ZonePageControl } from './zone-page-control'

export function ZoneChoiceStatus({
  zones,
  disabled,
}: {
  zones: ReturnType<typeof useAuthorizedZoneCatalog>
  disabled: boolean
}) {
  return (
    <>
      {zones.isError ? (
        <div className="flex flex-wrap items-center gap-2">
          <p className="field-error" role="alert">
            Some zone choices could not be loaded.
          </p>
          <Button
            type="button"
            variant="outline"
            disabled={disabled}
            onClick={zones.retry}
          >
            Retry loading zone choices
          </Button>
        </div>
      ) : zones.partial ? (
        <p className="secondary-note-compact">
          Some connections are unavailable. Only the zones shown can be
          selected.
        </p>
      ) : null}
      <ZonePageControl pagination={zones.pagination} disabled={disabled} />
    </>
  )
}
