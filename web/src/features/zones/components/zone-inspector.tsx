import { InspectorSection } from '@/components/layout/inspector-section'
import { MetadataList } from '@/components/data-display/metadata-list'
import { RecentActivityEntry } from '@/components/data-display/recent-activity-entry'
import { RecentActivityPanel } from '@/components/data-display/recent-activity-panel'
import { StatusMark } from '@/components/feedback/status-mark'
import { Button } from '@/components/ui/button'
import type { AuditEvent } from '@/features/audit/api'
import { AuditTrailLink } from '@/features/audit/components/audit-trail-link'
import { auditResourceLabel, auditStatusTone } from '@/features/audit/display'
import { type useUpdateDNSSEC } from '@/features/dnssec/queries'
import { ServerConnectionSection } from '@/features/servers/components/server-connection-section'
import { type ZoneEntry } from '../hooks/use-environment-zone-workspace'
import type { ProjectedRRset } from '../rrset-projection'

export function ZoneInspector({
  environmentId,
  entry,
  canManage,
  canDelete,
  showAudit,
  onRetryDNSSEC,
  dnssecMutation,
  onToggleDNSSEC,
  onViewDNSSEC,
  soa,
  soaValues,
  onEditSOA,
  auditItems,
  auditLoading,
  auditError,
  onRetryActivity,
  onDeleteZone,
}: {
  environmentId: string
  entry: ZoneEntry
  canManage: boolean
  canDelete: boolean
  showAudit: boolean
  onRetryDNSSEC: () => void
  dnssecMutation: ReturnType<typeof useUpdateDNSSEC>
  onToggleDNSSEC: (enabled: boolean) => void
  onViewDNSSEC: () => void
  soa: ProjectedRRset | undefined
  soaValues: Record<string, string>
  onEditSOA: (() => void) | undefined
  auditItems: AuditEvent[]
  auditLoading: boolean
  auditError: boolean
  onRetryActivity: () => void
  onDeleteZone: () => void
}) {
  const { server, zone } = entry
  const dnssec = zone.dnssec_details
  return (
    <div>
      <ServerConnectionSection server={server} />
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
      {showAudit ? (
        <RecentActivityPanel
          action={
            <AuditTrailLink
              environmentId={environmentId}
              serverId={server.id}
              zoneId={zone.id}
              size="compact"
              variant="outline"
            />
          }
          loading={
            auditLoading ? (
              <p className="text-text-faint text-[12px]">Loading activity…</p>
            ) : undefined
          }
          error={
            auditError ? (
              <div className="space-y-3">
                <p className="text-text-muted text-[12px]">
                  Activity is unavailable.
                </p>
                <Button
                  variant="outline"
                  size="compact"
                  onClick={onRetryActivity}
                >
                  Retry activity
                </Button>
              </div>
            ) : undefined
          }
          empty="No recent changes on this zone."
        >
          {auditItems.length > 0 ? (
            <div className="space-y-3">
              {auditItems.slice(0, 4).map((item) => (
                <RecentActivityEntry
                  key={item.id}
                  timestamp={item.created_at}
                  action={item.action}
                  resource={auditResourceLabel(item)}
                  tone={auditStatusTone(item.status)}
                />
              ))}
            </div>
          ) : null}
        </RecentActivityPanel>
      ) : null}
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
