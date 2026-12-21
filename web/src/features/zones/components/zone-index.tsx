import {
  ResourceIndex,
  ResourceIndexItem,
} from '@/components/collections/resource-index'
import { SearchFilterBar } from '@/components/collections/search-filter-bar'
import { Button } from '@/components/ui/button'
import type { Server } from '@/features/servers/api'
import { type ZoneEntry } from '../hooks/use-environment-zone-workspace'
import type { availableZoneKinds } from '../zone-kinds'
import type { ZonePagination } from '../hooks/use-zone-pages'
import { ZonePageControl } from './zone-page-control'

export function ZoneIndex({
  entries,
  total,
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
  selectedKey,
  onSelect,
  onNewZone,
  canCreateZone,
}: {
  entries: ZoneEntry[]
  total: number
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
  selectedKey: string
  onSelect: (entry: ZoneEntry) => void
  onNewZone: () => void
  canCreateZone: boolean
}) {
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
              incomplete
                ? `${entries.length} matching loaded zones`
                : `${entries.length} / ${total} zones`
            }
            {...(zoneSearch || serverFilter !== 'all' || kindFilter !== 'all'
              ? {
                  onClearFilters,
                }
              : {})}
          />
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
      {entries.map((entry) => (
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
            label:
              typeof entry.zone.dnssec !== 'boolean'
                ? entry.zone.dnssec_unavailable
                  ? 'DNSSEC configuration unavailable'
                  : 'DNSSEC configuration unknown'
                : entry.zone.dnssec
                  ? 'Signed'
                  : 'Unsigned',
          }}
          metadata={[
            entry.zone.kind,
            entry.zone.serial != null ? (
              <>
                Serial <span className="font-mono">{entry.zone.serial}</span>
              </>
            ) : null,
            typeof entry.zone.dnssec !== 'boolean'
              ? entry.zone.dnssec_unavailable
                ? 'DNSSEC unavailable'
                : 'DNSSEC unknown'
              : entry.zone.dnssec
                ? 'Signed'
                : 'Unsigned',
          ]}
          detail={`via ${entry.server.name}`}
          selected={entry.key === selectedKey}
          onClick={() => onSelect(entry)}
        />
      ))}
    </ResourceIndex>
  )
}
