import { useNavigate, useParams } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { useCallback, useEffect, useState } from 'react'

import {
  environmentChoices,
  readRememberedEnvironment,
  rememberEnvironmentSelection,
  resolveEnvironmentSelection,
} from '../context'
import { environmentCatalogQueryOptions } from '../queries'

export function useEnvironmentContext(enabled: boolean) {
  const catalog = useQuery({
    ...environmentCatalogQueryOptions(),
    select: environmentChoices,
    enabled,
    refetchInterval: 30_000,
  })
  const environments = enabled ? catalog.data?.items : undefined
  const { environmentId: requestedEnvironmentId } = useParams({ strict: false })
  const navigate = useNavigate()
  // The saved preference initializes this tab. Another tab cannot change its destination.
  const [remembered, setRemembered] = useState(() =>
    readRememberedEnvironment(),
  )
  // A paused session hides the workspace but must not unmount its overview.
  const selectedEnvironmentId = resolveEnvironmentSelection(
    catalog.data?.items ?? [],
    requestedEnvironmentId,
    remembered,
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
        to: '/environments/$environmentId',
        params: { environmentId: selectedEnvironment.id },
        replace: true,
      })
    } else {
      void navigate({ to: '/environments', replace: true })
    }
  }, [invalidSelection, navigate, selectedEnvironment])

  const current =
    selectedEnvironment?.id === requestedEnvironmentId
      ? requestedEnvironmentId
      : undefined
  if (current && current !== remembered) setRemembered(current)
  useEffect(() => {
    if (current) rememberEnvironmentSelection(current)
  }, [current])

  const selectEnvironment = useCallback(
    async (environmentId: string) => {
      const environment = environments?.find(
        (environment) => environment.id === environmentId,
      )
      if (!environment) return
      await navigate({
        to: '/environments/$environmentId',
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
