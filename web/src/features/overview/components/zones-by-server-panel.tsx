import { MeterBar, type MeterTone } from '@/components/data-display/meter-bar'
import { StatusIndicator } from '@/components/feedback/status-mark'
import type { StatusTone } from '@/components/feedback/status-tone'
import { DashboardSection } from '@/components/layout/dashboard-section'
import { cn } from '@/lib/utils'
import type { EnvironmentCensusServer } from '../api'
import { deriveServerIssue, formatProviderLabel } from '../census-summary'

const maxRenderedServers = 60

function serverMeterTone(
  issue: ReturnType<typeof deriveServerIssue>,
): MeterTone {
  if (issue?.tone === 'error') return 'error'
  if (issue?.tone === 'warning') return 'warning'
  if (issue?.tone === 'muted') return 'muted'
  return 'primary'
}

function serverDotTone(
  server: EnvironmentCensusServer,
  issue: ReturnType<typeof deriveServerIssue>,
): Exclude<StatusTone, 'violet'> {
  if (issue) return issue.tone
  if (server.test_status === 'passed') return 'success'
  return 'muted'
}

function serverIssueTextClass(tone: 'error' | 'warning' | 'muted'): string {
  // Warning yellow fails 4.5:1 text contrast on warm paper; pair the amber
  // indicator dot + meter with readable text-muted ink, reserving red text for errors.
  return tone === 'error' ? 'text-error' : 'text-text-muted'
}

function issuePriority(server: EnvironmentCensusServer): number {
  const issue = deriveServerIssue(server)
  if (issue?.tone === 'error') return 0
  if (issue?.tone === 'warning') return 1
  if (issue?.tone === 'muted') return 2
  return 3
}

function selectVisibleServers(
  servers: readonly EnvironmentCensusServer[],
): EnvironmentCensusServer[] {
  const sorted = [...servers].sort((a, b) => {
    const priorityDiff = issuePriority(a) - issuePriority(b)
    if (priorityDiff !== 0) return priorityDiff
    const aCount = a.zone_count ?? -1
    const bCount = b.zone_count ?? -1
    if (aCount !== bCount) return bCount - aCount
    return a.name.localeCompare(b.name)
  })
  return sorted.slice(0, maxRenderedServers)
}

export function ZonesByServerPanel({
  servers,
}: {
  servers: readonly EnvironmentCensusServer[]
}) {
  const maxZones = servers.reduce(
    (max, server) => Math.max(max, server.zone_count ?? 0),
    0,
  )
  const visible = selectVisibleServers(servers)
  const remaining = servers.length - visible.length

  const multiColumn = visible.length >= 2
  const threeColumn = visible.length >= 3
  const twoColFillers = multiColumn ? (2 - (visible.length % 2)) % 2 : 0
  const threeColFillers = threeColumn ? (3 - (visible.length % 3)) % 3 : 0

  const potentiallyScrollable = visible.length > 3

  return (
    <DashboardSection title="Zones by configured server" flush>
      <div
        tabIndex={potentiallyScrollable ? 0 : undefined}
        role={potentiallyScrollable ? 'region' : undefined}
        aria-label={potentiallyScrollable ? 'Configured servers' : undefined}
        className="focus-visible:outline-primary-deep max-h-[172px] overflow-y-auto focus-visible:outline-2 focus-visible:-outline-offset-2"
      >
        <div
          className={cn(
            'bg-border grid grid-cols-1 gap-px',
            multiColumn && 'md:grid-cols-2',
            threeColumn && 'xl:grid-cols-3',
          )}
        >
          {visible.map((server) => {
            const count = server.zone_count ?? null
            const recordCount = server.record_count ?? null
            const issue = deriveServerIssue(server)

            return (
              <div key={server.id} className="bg-canvas px-page-gutter py-3">
                <div className="flex items-baseline justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-2">
                    <StatusIndicator
                      tone={serverDotTone(server, issue)}
                      size="small"
                      {...(!issue
                        ? {
                            label:
                              server.test_status === 'passed'
                                ? 'Connection healthy'
                                : 'Connection not tested',
                          }
                        : {})}
                    />
                    <span
                      title={server.name}
                      className="truncate text-[12.5px] font-medium"
                    >
                      {server.name}
                    </span>
                    <span
                      className={cn(
                        'text-text-faint hidden truncate text-[11px] sm:inline',
                        threeColumn && 'xl:hidden 2xl:inline',
                      )}
                    >
                      {formatProviderLabel(server.provider)}
                    </span>
                  </div>
                  <div className="shrink-0 text-right">
                    {count === null ? (
                      <span
                        className={`text-[12px] font-medium ${serverIssueTextClass(issue?.tone ?? 'muted')}`}
                      >
                        {issue?.label ?? 'Unavailable'}
                      </span>
                    ) : (
                      <>
                        <span className="text-foreground text-[12px] font-semibold">
                          <span className="mono">{count}</span>{' '}
                          {count === 1 ? 'zone' : 'zones'}
                        </span>
                        {recordCount !== null ? (
                          <span className="text-text-faint ml-2 text-[11px]">
                            <span className="mono">{recordCount}</span>{' '}
                            {recordCount === 1 ? 'record' : 'records'}
                          </span>
                        ) : null}
                        {issue ? (
                          <span
                            className={cn(
                              'text-[11.5px] font-medium',
                              recordCount === null ? 'ml-2' : 'block',
                              serverIssueTextClass(issue.tone),
                            )}
                          >
                            {issue.label}
                          </span>
                        ) : null}
                      </>
                    )}
                  </div>
                </div>
                <div className="mt-1.5">
                  <MeterBar
                    value={count}
                    max={maxZones}
                    tone={serverMeterTone(issue)}
                  />
                </div>
              </div>
            )
          })}
          {twoColFillers === 1 ? (
            <div
              aria-hidden="true"
              className={cn(
                'bg-canvas hidden md:block',
                threeColumn && 'xl:hidden',
              )}
            />
          ) : null}
          {Array.from({ length: threeColFillers }, (_, index) => (
            <div
              key={`filler-${index}`}
              aria-hidden="true"
              className="bg-canvas hidden xl:block"
            />
          ))}
        </div>
      </div>
      {remaining > 0 ? (
        <div className="border-border text-text-muted px-page-gutter border-t py-2 text-[11.5px]">
          +{remaining} more configured{' '}
          {remaining === 1 ? 'connection' : 'connections'}
        </div>
      ) : null}
    </DashboardSection>
  )
}
