import {
  ResourceIndex,
  ResourceIndexItem,
} from '@/components/collections/resource-index'
import { SearchFilterBar } from '@/components/collections/search-filter-bar'
import { Button } from '@/components/ui/button'
import type { Server } from '@/features/servers/api'
import type {
  ZoneEntry,
  ZoneGroup,
} from '../hooks/use-environment-zone-workspace'
import type { availableZoneKinds } from '../zone-kinds'
import type { ZonePagination } from '../hooks/use-zone-pages'
import { ZonePageControl } from './zone-page-control'

function directorySigning(zone: ZoneEntry['zone']) {
  if (typeof zone.dnssec === 'boolean')
    return zone.dnssec ? 'Signed' : 'Unsigned'
  if (zone.dnssec_unavailable) return 'DNSSEC unavailable'
  if (zone.dnssec_deferred) return 'DNSSEC pending'
  return 'DNSSEC unsupported'
}

export function ZoneIndex({
  groups,
  selectedGroup,
  onRetry,
  incomplete,
  pagination,
  kinds,
  servers,
  zoneSearch,
  setZoneSearch,
  serverFilter,
  setServerFilter,
  kindFilter,
  setKindFilter,
  onClearFilters,
  onSelect,
  onNewZone,
  canCreateZone,
}: {
  groups: ZoneGroup[]
  selectedGroup: ZoneGroup | undefined
  onRetry: (() => void) | undefined
  incomplete: boolean
  pagination: ZonePagination
  kinds: ReturnType<typeof availableZoneKinds>
  servers: Server[]
  zoneSearch: string
  setZoneSearch: (value: string) => Promise<void>
  serverFilter: string
  setServerFilter: (value: string) => void
  kindFilter: string
  setKindFilter: (value: string) => void
  onClearFilters: () => void
  onSelect: (entry: ZoneEntry) => void
  onNewZone: () => void
  canCreateZone: boolean
}) {
  const verified = groups.filter(({ entry }) => !entry.unresolved)
  const unresolved = groups.filter(({ entry }) => entry.unresolved)
  const renderGroup = (group: ZoneGroup) => {
    const { entry } = group
    const count = group.copies.length
    const signing = directorySigning(entry.zone)
    return (
      <ResourceIndexItem
        key={entry.key}
        title={entry.zone.name}
        status={{
          tone:
            typeof entry.zone.dnssec !== 'boolean'
              ? 'muted'
              : entry.zone.dnssec
                ? 'success'
                : 'warning',
          label: signing,
        }}
        metadata={[
          entry.zone.kind,
          entry.zone.serial != null ? (
            <>
              Serial <span className="font-mono">{entry.zone.serial}</span>
            </>
          ) : null,
          signing,
        ]}
        detail={
          entry.unresolved
            ? `Unresolved · ${entry.server.name}${entry.view ? ' · ' + entry.view : ''}`
            : group.hasMore
              ? `${count} ${count === 1 ? 'copy' : 'copies'} loaded · via ${entry.server.name}`
              : count > 1
                ? `${count} copies · via ${entry.server.name}`
                : `via ${entry.server.name}`
        }
        selected={group === selectedGroup}
        onClick={() => onSelect(entry)}
      />
    )
  }
  return (
    <ResourceIndex
      label="DNS zones"
      controls={
        <div className="grid gap-3">
          <SearchFilterBar
            layout="sidebar"
            filters={[
              {
                id: 'dns-zone-search',
                label: 'Zone search',
                type: 'text',
                value: zoneSearch,
                placeholder: 'zone name…',
                onValueChange: setZoneSearch,
              },
              {
                id: 'dns-zone-server',
                label: 'Server',
                type: 'select',
                value: serverFilter,
                options: [
                  { value: 'all', label: 'any server' },
                  ...servers.map((server) => ({
                    value: server.id,
                    label: server.name,
                  })),
                ],
                onValueChange: setServerFilter,
              },
              {
                id: 'dns-zone-kind',
                label: 'Kind',
                type: 'select',
                value: kindFilter,
                options: [{ value: 'all', label: 'any kind' }, ...kinds],
                onValueChange: setKindFilter,
              },
            ]}
            summary={
              unresolved.length
                ? `Loaded ${verified.length} verified · ${unresolved.length} unresolved`
                : incomplete
                  ? `${verified.length} matching loaded zones`
                  : `${verified.length} zones`
            }
            {...(zoneSearch || serverFilter !== 'all' || kindFilter !== 'all'
              ? {
                  onClearFilters,
                }
              : {})}
          />
          {onRetry ? (
            <div className="space-y-1">
              <p className="secondary-note-compact" role="status">
                Zone list refresh failed.
              </p>
              <Button variant="outline" size="compact" onClick={onRetry}>
                Refresh zone list
              </Button>
            </div>
          ) : null}
          <ZonePageControl pagination={pagination} />
        </div>
      }
      footer={
        canCreateZone ? (
          <Button width="full" onClick={onNewZone}>
            + New zone
          </Button>
        ) : undefined
      }
    >
      {verified.map(renderGroup)}
      {unresolved.length > 0 ? (
        <section aria-label="Unresolved copies">
          <h3 className="label border-border border-b px-4 py-3">
            Unresolved copies
          </h3>
          {unresolved.map(renderGroup)}
        </section>
      ) : null}
    </ResourceIndex>
  )
}
