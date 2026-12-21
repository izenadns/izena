const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

export function isUuid(value: string): boolean {
  return uuidPattern.test(value)
}

// Reject malformed identifiers before a resource route can issue an API call.
export function parseUuidParam<T extends string>(
  name: T,
  params: Record<string, string>,
): Record<T, string> | false {
  const value = params[name]
  return value && isUuid(value)
    ? ({ [name]: value.toLowerCase() } as Record<T, string>)
    : false
}
