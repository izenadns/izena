import { useNavigate, useParams } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { useCallback, useEffect } from 'react'

import {
  readRememberedEnvironment,
  rememberEnvironmentSelection,
  resolveEnvironmentSelection,
  environmentEntryRoute,
} from '../context'
import { environmentCatalogQueryOptions } from '../queries'

export function useEnvironmentContext(enabled: boolean) {
  const catalog = useQuery({
    ...environmentCatalogQueryOptions(),
    enabled,
    refetchInterval: 30_000,
  })
  const environments = enabled ? catalog.data?.items : undefined
  const { environmentId: requestedEnvironmentId } = useParams({ strict: false })
  const navigate = useNavigate()
  const selectedEnvironmentId = resolveEnvironmentSelection(
    environments ?? [],
    requestedEnvironmentId,
    readRememberedEnvironment(),
  )
  const selectedEnvironment = environments?.find(
    (environment) => environment.id === selectedEnvironmentId,
  )
  const invalidSelection =
    catalog.isSuccess &&
    !catalog.isFetching &&
    environments !== undefined &&
    !!requestedEnvironmentId &&
    !environments.some(
      (environment) => environment.id === requestedEnvironmentId,
    )

  useEffect(() => {
    if (!invalidSelection) return
    if (selectedEnvironment) {
      void navigate({
        to: environmentEntryRoute(selectedEnvironment),
        params: { environmentId: selectedEnvironment.id },
        replace: true,
      })
    } else {
      void navigate({ to: '/environments', replace: true })
    }
  }, [invalidSelection, navigate, selectedEnvironment])

  useEffect(() => {
    if (
      requestedEnvironmentId &&
      selectedEnvironment?.id === requestedEnvironmentId
    )
      rememberEnvironmentSelection(requestedEnvironmentId)
  }, [requestedEnvironmentId, selectedEnvironment?.id])

  const selectEnvironment = useCallback(
    async (environmentId: string) => {
      const environment = environments?.find(
        (environment) => environment.id === environmentId,
      )
      if (!environment) return
      await navigate({
        to: environmentEntryRoute(environment),
        params: { environmentId },
      })
    },
    [navigate, environments],
  )

  return {
    environments: environments ?? [],
    selectedEnvironmentId,
    selectedEnvironment,
    selectEnvironment,
  }
}
