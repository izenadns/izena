import type { ReactNode } from 'react'
import { OperationalEmptyState } from '@/components/feedback/operational-empty-state'
import { Button } from '@/components/ui/button'
import { NoServersState } from '@/features/servers/components/no-servers-state'
import { Link } from '@tanstack/react-router'

export function DnsEmptyState({
  variant,
  partial = false,
  notice,
  canCreateZone,
  canConfigureServer = false,
  environmentId,
  onNewZone,
  onRetry,
  refreshPending,
}: {
  variant: 'unconfigured' | 'unavailable' | 'empty'
  partial?: boolean
  notice?: ReactNode
  canCreateZone: boolean
  canConfigureServer?: boolean
  environmentId: string
  onNewZone: () => void
  onRetry?: () => void
  refreshPending?: boolean
}) {
  if (variant === 'unconfigured')
    return (
      <NoServersState
        canManage={canConfigureServer}
        readOnlyAction={
          <Button asChild variant="secondary">
            <Link
              to="/environments/$environmentId/servers"
              params={{ environmentId }}
            >
              Review connections
            </Link>
          </Button>
        }
        action={
          <Button asChild>
            <Link
              to="/environments/$environmentId/servers"
              params={{ environmentId }}
            >
              Configure server
            </Link>
          </Button>
        }
      />
    )
  const unavailable = variant === 'unavailable'

  const title = unavailable
    ? 'No DNS server is available'
    : partial
      ? 'The zone list is incomplete'
      : 'This environment has no zones yet'
  const blocked = unavailable
    ? 'Zone creation stays disabled until at least one configured connection can reach its DNS provider.'
    : !canCreateZone
      ? 'Ask an environment owner to create the first zone.'
      : undefined
  const steps = unavailable
    ? [
        {
          label: 'Review connections',
          detail:
            'Check each endpoint, server id, credentials and TLS settings.',
        },
        {
          label: 'Create a zone',
          detail:
            'Retry the connections, then create a zone on a reachable server.',
        },
      ]
    : [
        {
          label: 'Create a zone',
          detail:
            'Choose a zone kind and fill in the fields from its provider.',
        },
        {
          label: 'Sign the zone',
          detail: 'Enable DNSSEC when the connection supports signing.',
        },
      ]

  return (
    <OperationalEmptyState
      title={title}
      description={unavailable ? undefined : notice}
      blocked={blocked}
      steps={steps}
      actions={
        unavailable ? (
          <>
            <Button onClick={onRetry}>Retry connections</Button>
            <Button asChild variant="outline">
              <Link
                to="/environments/$environmentId/servers"
                params={{ environmentId }}
              >
                Review connections
              </Link>
            </Button>
          </>
        ) : (
          <>
            {onRetry ? (
              <Button
                variant={canCreateZone ? 'secondary' : 'default'}
                onClick={onRetry}
                disabled={refreshPending}
              >
                Refresh zone list
              </Button>
            ) : null}
            {canCreateZone ? (
              <Button onClick={onNewZone}>+ New zone</Button>
            ) : null}
            <Button asChild variant="outline">
              <Link
                to="/environments/$environmentId/servers"
                params={{ environmentId }}
              >
                Review connections
              </Link>
            </Button>
          </>
        )
      }
    />
  )
}
