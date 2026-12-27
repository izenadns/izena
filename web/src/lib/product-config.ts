import type { RegisteredRouter, AbsoluteToPath } from '@tanstack/react-router'

export type EnvironmentDestination = Extract<
  AbsoluteToPath<RegisteredRouter, '/'>,
  `/environments/$environmentId/${string}`
>

export interface ProductConfig {
  name: string
  slug: string
  deletionNote?: string
  navigation?: readonly {
    to: EnvironmentDestination
    label: string
  }[]
  manualRetryCodes?: readonly string[]
  audit?: {
    parentType: string
    parentLabel: string
    itemLabel: string
    resourceDetails: readonly string[]
    errors: Readonly<Record<string, string>>
  }
}
