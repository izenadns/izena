import { Button } from '@/components/ui/button'

export function ServerActionButtons({
  canManage,
  testPending,
  onTest,
  onConfigure,
}: {
  canManage: boolean
  testPending: boolean
  onTest: () => void
  onConfigure: () => void
}) {
  return (
    <div className="flex flex-wrap gap-2">
      {canManage ? (
        <>
          <Button type="button" variant="secondary" onClick={onConfigure}>
            Configure
          </Button>
          <Button type="button" onClick={onTest} disabled={testPending}>
            {testPending ? 'Testing…' : 'Test connection'}
          </Button>
        </>
      ) : null}
    </div>
  )
}
