import { product } from '@/lib/product'
import type { AuditEvent } from './api'

type AuditStatusTone = 'error' | 'warning' | 'success'

export function auditStatusTone(status: AuditEvent['status']): AuditStatusTone {
  if (status === 'failed') return 'error'
  if (status === 'started') return 'warning'
  return 'success'
}

export function auditDetail(
  event: AuditEvent,
  key: string,
): string | undefined {
  const value = event.details[key]
  return value?.trim() ? value : undefined
}

export function auditActorLabel(event: AuditEvent): string {
  if (event.actor_kind === 'system') return 'System'
  return (
    event.actor_name ??
    event.actor_email ??
    event.actor_id ??
    event.actor_kind.replace('_', ' ')
  )
}

export function auditResourceLabel(event: AuditEvent): string {
  return (
    event.resource_name ??
    product.audit?.resourceDetails
      .map((key) => auditDetail(event, key))
      .find(Boolean) ??
    auditDetail(event, 'item_name') ??
    event.item_id ??
    auditDetail(event, 'item_id') ??
    (event.resource_type === product.audit?.parentType
      ? (event.parent_name ?? auditDetail(event, 'parent_name'))
      : undefined) ??
    event.resource_id ??
    event.resource_type
  )
}

export function auditErrorLabel(event: AuditEvent): string {
  const errorCode = event.error_code
  return (
    auditDetail(event, 'error_detail') ??
    (errorCode &&
    product.audit &&
    Object.hasOwn(product.audit.errors, errorCode)
      ? product.audit.errors[errorCode]
      : undefined) ??
    errorCode?.replaceAll('_', ' ') ??
    ''
  )
}
