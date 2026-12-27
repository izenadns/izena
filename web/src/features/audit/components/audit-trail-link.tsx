import { Link } from '@tanstack/react-router'
import type { ReactNode } from 'react'

import { Button, type ButtonProps } from '@/components/ui/button'

export function AuditTrailLink({
  environmentId,
  parent,
  itemId,
  children = 'View audit',
  ...buttonProps
}: {
  environmentId: string
  parent?: string
  itemId?: string
  children?: ReactNode
} & Omit<ButtonProps, 'asChild' | 'children'>) {
  const search = parent
    ? { parent, ...(itemId ? { item_id: itemId } : {}) }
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
