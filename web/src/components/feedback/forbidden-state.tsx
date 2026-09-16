import { EmptyState } from './empty-state'

export function ForbiddenState({
  title = 'This action is not available to your account',
  description = 'Select an authorized environment or contact your administrator for access.',
}: {
  title?: string
  description?: string
}) {
  return (
    <EmptyState
      eyebrow="Access denied"
      title={title}
      description={description}
    />
  )
}
