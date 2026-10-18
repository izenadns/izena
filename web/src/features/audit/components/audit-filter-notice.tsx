import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { Button } from '@/components/ui/button'

export function AuditFilterNotice({
  failed,
  error,
  retry,
}: {
  failed: boolean
  error: unknown
  retry: () => unknown
}) {
  if (!failed) return null
  return (
    <div className="px-page-gutter pt-4">
      <MutationErrorAlert
        failed
        error={error}
        title="Audit filters are unavailable"
        fallback="The complete filter choices could not be loaded. Retry the filters."
      />
      <Button variant="outline" onClick={() => void retry()}>
        Retry filters
      </Button>
    </div>
  )
}
