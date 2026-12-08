import { useEnvironmentAudit } from '@/features/audit/queries'
import { useEnvironmentCensus } from '../queries'

export function useEnvironmentOverviewData(
  environmentId: string | null | undefined,
) {
  const targetId = environmentId ?? ''
  const censusQuery = useEnvironmentCensus(targetId)
  const auditQuery = useEnvironmentAudit(
    targetId,
    { limit: 12 },
    { refetchInterval: 60_000 },
  )

  return {
    censusQuery,
    auditQuery,
  }
}
