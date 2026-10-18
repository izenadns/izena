export function auditDetailEntries(
  details: Record<string, string>,
): readonly { key: string; value: string }[] {
  const entries = Object.entries(details)
  return entries.map(([key, value]) => ({
    key,
    value,
  }))
}

export function formatAuditDetails(details: Record<string, string>): string {
  const entries = auditDetailEntries(details)
  if (entries.length === 0) return 'No additional details'

  return entries.map(({ key, value }) => `${key}=${value}`).join(', ')
}
