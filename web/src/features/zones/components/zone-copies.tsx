import { InspectorSection } from '@/components/layout/inspector-section'
import { Button } from '@/components/ui/button'
import { useNow } from '@/hooks/use-now'
import type { ZoneEntry } from '../hooks/use-environment-zone-workspace'
import { ZoneRecordCount, useZoneCountTime } from './zone-record-count'

export function ZoneCopies({
  copies,
  selectedKey,
  onSelect,
}: {
  copies: ZoneEntry[]
  selectedKey: string
  onSelect: (entry: ZoneEntry) => void
}) {
  const now = useZoneCountTime(
    copies.map((entry) => entry.zone),
    useNow(),
  )
  return (
    <InspectorSection title="Zone copies">
      <ul className="divide-border grid grid-cols-[minmax(0,1fr)_auto] gap-x-2 divide-y text-[12px]">
        {copies.map((entry) => {
          const selected = entry.key === selectedKey
          return (
            <li
              key={entry.key}
              className="col-span-full grid grid-cols-subgrid items-center gap-y-1 py-2 first:pt-0 last:pb-0"
            >
              <strong className="[overflow-wrap:anywhere]">
                {entry.server.name}
              </strong>
              <Button
                size="compact"
                variant="outline"
                width="full"
                aria-current={selected || undefined}
                aria-label={`${selected ? 'Selected' : 'Open'} copy on ${entry.server.name}`}
                disabled={selected}
                onClick={() => onSelect(entry)}
              >
                {selected ? 'Selected' : 'Open'}
              </Button>
              <p className="secondary-note-compact col-span-full">
                {entry.zone.kind} · Serial{' '}
                <span className="font-mono">{entry.zone.serial ?? '—'}</span>
              </p>
              <p className="secondary-note-compact col-span-full">
                Records{' '}
                <span className="font-mono">
                  <ZoneRecordCount
                    counts={entry.zone.observed_counts}
                    now={now}
                    measure="record_count"
                  />
                </span>
              </p>
            </li>
          )
        })}
      </ul>
    </InspectorSection>
  )
}
