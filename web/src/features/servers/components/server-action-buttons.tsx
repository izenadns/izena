import { Button } from '@/components/ui/button'

export function ServerActionButtons({
  canManage,
  testPending,
  onTest,
  onEdit,
}: {
  canManage: boolean
  testPending: boolean
  onTest: () => void
  onEdit: () => void
}) {
  return (
    <div className="flex flex-wrap gap-2">
      {canManage ? (
        <>
          <Button type="button" variant="secondary" onClick={onEdit}>
            Edit
          </Button>
          <Button type="button" onClick={onTest} disabled={testPending}>
            {testPending ? 'Testing…' : 'Test connection'}
          </Button>
        </>
      ) : null}
    </div>
  )
}
