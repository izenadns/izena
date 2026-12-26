import { useEnvironmentCatalog } from '@/features/environments/queries'
import { Link } from '@tanstack/react-router'

import { EmptyState } from '@/components/feedback/empty-state'
import { ErrorState } from '@/components/feedback/error-state'
import { ForbiddenState } from '@/components/feedback/forbidden-state'
import { LoadingState } from '@/components/feedback/loading-state'
import { Button } from '@/components/ui/button'
import { useSystemAccess } from '@/features/auth/queries'
import { NoEnvironmentsState } from '@/features/environments/components/no-environments-state'
import { useContext } from 'react'
import { SelectedEnvironmentContext } from '@/contexts/selected-environment'
import { isApiError } from '@/lib/api/errors'
import { OverviewContent } from '../components/overview-content'
import { useEnvironmentOverviewData } from '../hooks/use-environment-overview-data'

export function OverviewPage({
  environmentId,
}: { environmentId?: string } = {}) {
  const catalog = useEnvironmentCatalog()
  const access = useSystemAccess({
    enabled: catalog.isSuccess && catalog.data.items.length === 0,
  })
  const selected = useContext(SelectedEnvironmentContext)
  const selectedEnvironmentId = environmentId ?? selected ?? undefined
  const environment = catalog.data?.items.find(
    ({ id }) => id === selectedEnvironmentId,
  )
  const overview = useEnvironmentOverviewData(
    environment ? selectedEnvironmentId : undefined,
  )
  const retryOverview = () => {
    void overview.censusQuery.refetch()
    if (!overview.auditQuery.data) void overview.auditQuery.refetch()
  }

  if (catalog.isPending && !catalog.data)
    return <LoadingState title="Loading environment overview…" />
  if (catalog.isError && !catalog.data?.items.length) {
    return (
      <ErrorState
        title="Environment overview is unavailable"
        description={
          isApiError(catalog.error)
            ? catalog.error.message
            : 'The environment catalog could not be read.'
        }
        retry={() => void catalog.refetch()}
      />
    )
  }
  if (
    (overview.censusQuery.isError &&
      isApiError(overview.censusQuery.error) &&
      overview.censusQuery.error.status === 403) ||
    (overview.auditQuery.isError &&
      isApiError(overview.auditQuery.error) &&
      overview.auditQuery.error.status === 403)
  ) {
    return <ForbiddenState retry={retryOverview} />
  }
  if (
    selectedEnvironmentId &&
    overview.censusQuery.isPending &&
    !overview.censusQuery.isError
  )
    return <LoadingState title="Loading environment overview…" />
  if (overview.censusQuery.isError && !overview.censusQuery.data) {
    return (
      <ErrorState
        title="Environment overview could not be loaded"
        description={
          isApiError(overview.censusQuery.error)
            ? overview.censusQuery.error.message
            : 'Metrics could not be loaded for this environment.'
        }
        retry={retryOverview}
      />
    )
  }

  if (!catalog.data || catalog.data.items.length === 0)
    return (
      <NoEnvironmentsState
        access={access}
        actions={
          <Button asChild>
            <Link to="/environments">Create environment</Link>
          </Button>
        }
      />
    )
  if (!environment || !overview.censusQuery.data)
    return (
      <EmptyState
        title="Choose an environment to continue"
        description="Your account does not currently have access to an operational DNS environment."
      />
    )

  return (
    <OverviewContent
      key={environment.id}
      environment={environment}
      census={overview.censusQuery.data}
      auditQuery={overview.auditQuery}
      refreshFailed={overview.censusQuery.isError}
      onRetryRefresh={overview.censusQuery.refetch}
    />
  )
}
