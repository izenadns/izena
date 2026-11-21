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
    event.rrset_name ??
    auditDetail(event, 'rrset_name') ??
    auditDetail(event, 'record_name') ??
    auditDetail(event, 'record_id') ??
    auditDetail(event, 'zone_name') ??
    event.zone_id ??
    auditDetail(event, 'zone_id') ??
    (event.resource_type === 'server' ? event.server_name : undefined) ??
    event.resource_id ??
    event.resource_type
  )
}

export function auditErrorLabel(event: AuditEvent): string {
  const errorCode = event.error_code
  return (
    auditDetail(event, 'error_detail') ??
    (errorCode === 'dns_provider_validation'
      ? 'The DNS provider rejected the request'
      : (errorCode?.replaceAll('_', ' ') ?? ''))
  )
}
