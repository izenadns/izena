import { Link } from '@tanstack/react-router'
import type { ReactNode } from 'react'

import { Button, type ButtonProps } from '@/components/ui/button'

export function AuditTrailLink({
  environmentId,
  serverId,
  zoneId,
  children = 'View audit',
  ...buttonProps
}: {
  environmentId: string
  serverId?: string
  zoneId?: string
  children?: ReactNode
} & Omit<ButtonProps, 'asChild' | 'children'>) {
  const search = serverId
    ? { server: serverId, ...(zoneId ? { zone: zoneId } : {}) }
    : {}

  return (
    <Button asChild {...buttonProps}>
      <Link
        to="/environments/$environmentId/audit"
        params={{ environmentId }}
        search={search}
      >
        {children}
      </Link>
    </Button>
  )
}
