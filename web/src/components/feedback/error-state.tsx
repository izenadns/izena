import { useDocumentTitle } from '@/hooks/use-document-title'
import { PageHeader } from '@/components/layout/page-header'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'

export function RefreshError({
  retry,
  pending,
}: {
  retry: () => void
  pending: boolean
}) {
  return (
    <div role="alert">
      Access could not be refreshed.{' '}
      <Button
        type="button"
        variant="outline"
        disabled={pending}
        onClick={retry}
      >
        Try again
      </Button>
    </div>
  )
}

export function ErrorState({
  title = 'The request could not be completed',
  description = 'Try again. If the problem persists, contact your administrator.',
  retry,
}: {
  title?: string
  description?: string
  retry?: () => void
}) {
  useDocumentTitle('Error')
  return (
    <section className="empty-state-frame">
      <PageHeader title="Unable to continue" />
      <div className="mt-7">
        <Alert variant="error">
          <AlertTitle>{title}</AlertTitle>
          <AlertDescription>{description}</AlertDescription>
        </Alert>
      </div>
      {retry ? (
        <div className="mt-7">
          <Button type="button" onClick={retry}>
            Try again
          </Button>
        </div>
      ) : null}
    </section>
  )
}
