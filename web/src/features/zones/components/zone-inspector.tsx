import { parentKey } from '@/lib/resources'
import { serverParent } from '@/features/servers/server-parent'
import { InspectorSection } from '@/components/layout/inspector-section'
import { MetadataList } from '@/components/data-display/metadata-list'
import { StatusMark } from '@/components/feedback/status-mark'
import { Button } from '@/components/ui/button'
import type { useEnvironmentAudit } from '@/features/audit/queries'
import { RecentAuditActivity } from '@/features/audit/components/recent-audit-activity'
import { type useUpdateDNSSEC } from '@/features/dnssec/queries'
import { ServerConnectionSection } from '@/features/servers/components/server-connection-section'
import { type ZoneEntry } from '../hooks/use-environment-zone-workspace'
import type { ProjectedRRset } from '../rrset-projection'

export function ZoneInspector({
  environmentId,
  entry,
  copies,
  canManage,
  canDelete,
  onRetryDNSSEC,
  dnssecMutation,
  onToggleDNSSEC,
  onViewDNSSEC,
  soa,
  soaValues,
  onEditSOA,
  auditQuery,
  onDeleteZone,
}: {
  environmentId: string
  entry: ZoneEntry
  copies: React.ReactNode
  canManage: boolean
  canDelete: boolean
  onRetryDNSSEC: () => void
  dnssecMutation: ReturnType<typeof useUpdateDNSSEC>
  onToggleDNSSEC: (enabled: boolean) => void
  onViewDNSSEC: () => void
  soa: ProjectedRRset | undefined
  soaValues: Record<string, string>
  onEditSOA: (() => void) | undefined
  auditQuery: ReturnType<typeof useEnvironmentAudit>
  onDeleteZone: () => void
}) {
  const { server, zone } = entry
  const dnssec = zone.dnssec_details
  return (
    <div>
      <ServerConnectionSection server={server} />
      {zone.role || entry.transfer_role || entry.unresolved ? (
        <InspectorSection title="Zone role">
          <MetadataList
            items={[
              { label: 'Role', value: entry.transfer_role ?? zone.kind },
              ...(zone.role
                ? [{ label: 'Your access', value: zone.role }]
                : []),
              ...(entry.view ? [{ label: 'View', value: entry.view }] : []),
              ...(entry.suppliers?.length
                ? [{ label: 'Source', value: entry.suppliers.join(', ') }]
                : []),
              ...(entry.unresolved
                ? [{ label: 'Relationship', value: 'Unresolved' }]
                : []),
            ]}
          />
        </InspectorSection>
      ) : null}
      {copies}
      {zone.capabilities?.view_soa ? (
        <InspectorSection title="SOA parameters">
          {soa ? (
            <div className="text-[11px]">
              <MetadataList
                items={[
                  {
                    label: 'nameserver',
                    value: soaValues.mname || '—',
                    technical: true,
                    truncate: true,
                  },
                  {
                    label: 'mailbox',
                    value: soaValues.rname || '—',
                    technical: true,
                    truncate: true,
                  },
                  {
                    label: 'serial',
                    value: soaValues.serial || '—',
                    technical: true,
                  },
                  {
                    label: 'refresh',
                    value: soaValues.refresh || '—',
                    technical: true,
                  },
                  {
                    label: 'retry',
                    value: soaValues.retry || '—',
                    technical: true,
                  },
                  {
                    label: 'expire',
                    value: soaValues.expire || '—',
                    technical: true,
                  },
                  {
                    label: 'negative ttl',
                    value: soaValues.minimum || '—',
                    technical: true,
                  },
                ]}
              />
            </div>
          ) : (
            <p className="secondary-note-compact">
              No SOA record was returned.
            </p>
          )}
          {canManage && zone.capabilities?.edit_soa && onEditSOA ? (
            <div className="mt-3">
              <Button width="full" variant="secondary" onClick={onEditSOA}>
                {soa ? 'Edit SOA RRset' : 'Create SOA RRset'}
              </Button>
            </div>
          ) : null}
        </InspectorSection>
      ) : null}
      {zone.capabilities?.dnssec.inspect ? (
        <InspectorSection title="Signing">
          {dnssec ? (
            <>
              <StatusMark
                label={
                  dnssec.active === undefined
                    ? 'Signing status unknown'
                    : dnssec.active
                      ? dnssec.enabled
                        ? 'Signed'
                        : 'Signing still active'
                      : 'Unsigned'
                }
                tone={dnssec.active === true ? 'success' : 'warning'}
              />
              {(dnssec.enabled || dnssec.active) &&
              zone.capabilities.dnssec.key_metadata ? (
                <div className="mt-2">
                  <Button
                    width="full"
                    variant="secondary"
                    onClick={onViewDNSSEC}
                  >
                    View DNSSEC details
                  </Button>
                </div>
              ) : null}
              {canManage &&
              zone.capabilities?.dnssec.inspect &&
              zone.capabilities.dnssec.signing === 'supported' ? (
                <div className="mt-3">
                  <Button
                    width="full"
                    variant={dnssec.enabled ? 'destructive' : 'secondary'}
                    disabled={dnssecMutation.isPending}
                    onClick={() => onToggleDNSSEC(!dnssec.enabled)}
                  >
                    {dnssecMutation.isPending
                      ? 'Updating…'
                      : dnssec.enabled
                        ? 'Disable DNSSEC'
                        : 'Secure zone'}
                  </Button>
                </div>
              ) : null}
            </>
          ) : (
            <div className="space-y-3">
              <p className="secondary-note-compact">
                DNSSEC state unavailable.
              </p>
              <Button variant="outline" size="compact" onClick={onRetryDNSSEC}>
                Try again
              </Button>
            </div>
          )}
        </InspectorSection>
      ) : null}
      <RecentAuditActivity
        query={auditQuery}
        environmentId={environmentId}
        parent={parentKey(serverParent(server.id))}
        itemId={zone.id}
        empty="No recent changes on this zone."
      />
      {canDelete ? (
        <InspectorSection title="Delete zone">
          <p className="text-text-faint text-[11px] leading-relaxed">
            Removes the zone from its provider immediately. There is no undo.
          </p>
          <div className="mt-3">
            <Button
              width="full"
              variant="outline-destructive"
              onClick={onDeleteZone}
            >
              Delete zone
            </Button>
          </div>
        </InspectorSection>
      ) : null}
    </div>
  )
}
