import type { AuditEvent } from './api'
import { formatAuditDetails } from './details'
import {
  auditActorLabel,
  auditDetail,
  auditErrorLabel,
  auditResourceLabel,
} from './display'

/** This download is for spreadsheet viewing; formula-like values stay text. */
function csvCell(value: string): string {
  const spreadsheetFormula =
    /^[=+\-@＝＋－＠]/u.test(value.replace(/^[\p{Cc}\s]+/u, '')) ||
    /^[\t\r\n]/u.test(value)
  const text = spreadsheetFormula ? `\t${value}` : value
  return `"${text.replaceAll('"', '""')}"`
}

export function createAuditCsv(rows: readonly AuditEvent[]): string {
  const head = 'timestamp,actor,actor_kind,action,resource,parent,result,detail'
  const body = rows.map((event) => {
    return [
      event.created_at,
      auditActorLabel(event),
      event.actor_kind,
      event.action,
      auditResourceLabel(event),
      event.parent_name ??
        auditDetail(event, 'parent_name') ??
        event.parent?.id ??
        auditDetail(event, 'parent_id') ??
        '',
      event.status,
      `${formatAuditDetails(event.details)}${auditErrorLabel(event) && !auditDetail(event, 'error_detail') ? ` (${auditErrorLabel(event)})` : ''}`,
    ]
      .map(csvCell)
      .join(',')
  })
  return `${[head, ...body].join('\n')}\n`
}
