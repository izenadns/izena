import { formatUTCTimestamp } from '@/lib/format/date'
import {
  createColumnHelper,
  metaHelper,
  rowPaginationFeature,
  tableFeatures,
} from '@tanstack/react-table'

import { PrincipalName } from '@/components/data-display/principal-name'
import { StatusMark } from '@/components/feedback/status-mark'
import type { DataTableColumnMeta } from '@/components/collections/data-table'
import type { AuditEvent } from '../api'
import { auditActorLabel, auditStatusTone } from '../display'
import { AuditResourceDetails } from './audit-details'

export const auditTableFeatures = tableFeatures({
  rowPaginationFeature,
  columnMeta: metaHelper<DataTableColumnMeta>(),
})
const column = createColumnHelper<typeof auditTableFeatures, AuditEvent>()
const topAligned = { cell: { verticalAlign: 'top' } } as const

export const auditColumns = column.columns([
  column.accessor('created_at', {
    header: 'Time',
    meta: { ...topAligned, width: 232 },
    cell: ({ row }) => (
      <time
        className="technical-value whitespace-nowrap"
        dateTime={row.original.created_at}
      >
        {formatUTCTimestamp(row.original.created_at)}
      </time>
    ),
  }),
  column.accessor('actor_id', {
    header: 'Actor',
    meta: { ...topAligned, width: 224 },
    cell: ({ row }) => (
      <PrincipalName
        kind={row.original.actor_kind}
        detail={row.original.actor_email ?? undefined}
      >
        {auditActorLabel(row.original)}
      </PrincipalName>
    ),
  }),
  column.accessor('action', {
    header: 'Action',
    meta: { ...topAligned, width: 200 },
    cell: ({ row }) => (
      <span className="font-medium [overflow-wrap:anywhere]">
        {row.original.action}
      </span>
    ),
  }),
  column.accessor('status', {
    header: 'Result',
    meta: { ...topAligned, width: 128, head: { align: 'right' } },
    cell: ({ row }) => (
      <div className="flex justify-end">
        <StatusMark
          label={row.original.status}
          tone={auditStatusTone(row.original.status)}
          align="end"
          shrink
        />
      </div>
    ),
  }),
  column.accessor('resource_id', {
    header: 'Resource',
    meta: { ...topAligned, minWidth: 320 },
    cell: ({ row }) => <AuditResourceDetails event={row.original} />,
  }),
])
