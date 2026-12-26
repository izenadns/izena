import { MetadataList } from '@/components/data-display/metadata-list'
import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { StatusMark } from '@/components/feedback/status-mark'
import { InspectorSection } from '@/components/layout/inspector-section'
import type { Server } from '../api'
import { formatProbeDate, serverConnectionStatus } from '../status'

export function ServerConnectionSection({
  server,
  testError,
}: {
  server: Server
  testError?: unknown
}) {
  const status = serverConnectionStatus(
    server.last_test_status,
    server.last_test_code,
    server.degraded,
  )

  return (
    <InspectorSection title="Server connection">
      {testError ? (
        <MutationErrorAlert
          failed
          error={testError}
          title="Connection test failed"
          fallback="The server did not return a usable response. Try the connection test again."
        />
      ) : null}
      <StatusMark label={status.label} tone={status.variant} />
      {server.last_test_status === 'failed' && server.last_test_code ? (
        <p className="text-text-muted mt-3 text-[12px] leading-relaxed">
          Last probe returned {server.last_test_code.replaceAll('_', ' ')}.
        </p>
      ) : null}
      <div className="mt-3">
        <MetadataList
          items={[
            { label: 'Server', value: server.name, truncate: true },
            { label: 'Provider', value: server.provider_name ?? '—' },
            {
              label: 'Version',
              value: server.discovered_version ?? 'Not discovered',
              technical: true,
            },
            ...(server.endpoints?.length
              ? [{ label: 'Endpoints', value: String(server.endpoints.length) }]
              : []),
            ...Object.entries(
              server.endpoints?.length ? {} : server.settings,
            ).map(([key, value]) => ({
              label: key[0]?.toUpperCase() + key.slice(1).replaceAll('_', ' '),
              value,
              technical: true,
              truncate: true,
            })),
            {
              label: 'Last check',
              value: formatProbeDate(server.last_tested_at),
            },
          ]}
        />
      </div>
    </InspectorSection>
  )
}
