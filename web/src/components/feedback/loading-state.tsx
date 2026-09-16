import { PageHeader } from '@/components/layout/page-header'

export function LoadingState({ title = 'Loading…' }: { title?: string }) {
  return (
    <section className="empty-state-frame" aria-busy="true" role="status">
      <PageHeader eyebrow="Loading" title={title} />
    </section>
  )
}
