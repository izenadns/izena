import { PageHeader } from '@/components/layout/page-header'

export function EmptyState({
  eyebrow,
  title,
  description,
}: {
  eyebrow?: string
  title: string
  description?: string
}) {
  return (
    <section className="empty-state-frame">
      <PageHeader
        {...(eyebrow ? { eyebrow } : {})}
        title={title}
        {...(description ? { description } : {})}
      />
    </section>
  )
}
