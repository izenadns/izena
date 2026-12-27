import type { ReactNode } from 'react'
import type { EnvironmentSummary } from '@/features/environments/context'
import type { EnvironmentInventory } from './api'

export interface OverviewConfig {
  environmentColor: string
  otherColor: string
  resources?: readonly { key: string; label: string; color: string }[]
  inventory?: {
    expiresAt: (inventory: EnvironmentInventory) => string | null | undefined
    expiredMessage: string
    render: (
      environment: EnvironmentSummary,
      inventory: EnvironmentInventory,
      expired: boolean,
    ) => {
      empty?: ReactNode
      freshness?: ReactNode
      actions?: ReactNode
      summary?: ReactNode
      details?: ReactNode
    }
  }
}
