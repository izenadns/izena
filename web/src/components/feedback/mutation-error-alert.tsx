import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { isApiError } from '@/lib/api/errors'

/** Typed API guidance or a safe fallback for a failed transport request. */
export function MutationErrorAlert({
  failed,
  error,
  title,
  fallback,
}: {
  failed: boolean
  error: unknown
  title: string
  fallback: string
}) {
  if (!failed) return null
  return (
    <Alert variant="error">
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>
        {isApiError(error) ? error.message : fallback}
      </AlertDescription>
    </Alert>
  )
}
