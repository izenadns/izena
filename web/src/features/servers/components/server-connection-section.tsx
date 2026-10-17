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
            { label: 'Provider', value: 'PowerDNS Authoritative' },
            {
              label: 'Version',
              value: server.discovered_version ?? 'Not discovered',
              technical: true,
            },
            {
              label: 'TLS trust',
              value: server.ca_bundle_configured
                ? 'Private CA'
                : 'System trust',
            },
            {
              label: 'Endpoint',
              value: server.base_url,
              technical: true,
              truncate: true,
            },
            {
              label: 'Server id',
              value: server.server_id,
              technical: true,
              truncate: true,
            },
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
