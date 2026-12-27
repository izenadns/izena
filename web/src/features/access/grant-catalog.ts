import type { ComponentType } from 'react'
import type { UseQueryOptions } from '@tanstack/react-query'
import type { ResourceParent, ResourceTarget } from '@/lib/api/openapi.gen'
import type { EnvironmentGrant } from './api'

export type PickerProps<T> = {
  environmentId: string
  selected: T[]
  disabled: boolean
  onChange: (selection: T[]) => void
}

type NameQuery = Pick<UseQueryOptions<{ name: string }>, 'queryKey' | 'queryFn'>

export interface GrantCatalog {
  selection?: {
    roleDetails: Record<EnvironmentGrant['role'], string>
    kind: string
    parent: string
    item: string
    help: string
    ParentPicker: ComponentType<PickerProps<ResourceParent>>
    ItemPicker: ComponentType<PickerProps<ResourceTarget>>
    parentQuery: (environmentId: string, parentId: string) => NameQuery
    itemQuery: (
      environmentId: string,
      parentId: string,
      itemId: string,
    ) => NameQuery
  }
}
