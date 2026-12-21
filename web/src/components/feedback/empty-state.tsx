import { PageHeader } from '@/components/layout/page-header'
import { Button } from '@/components/ui/button'

export function EmptyState({
  eyebrow,
  title,
  description,
  retry,
}: {
  eyebrow?: string
  title: string
  description?: string
  retry?: () => void
}) {
  return (
    <section className="empty-state-frame">
      <PageHeader
        {...(eyebrow ? { eyebrow } : {})}
        title={title}
        {...(description ? { description } : {})}
      />
      {retry && (
        <div className="mt-7">
          <Button type="button" onClick={retry}>
            Try again
          </Button>
        </div>
      )}
    </section>
  )
}
