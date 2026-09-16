const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

/**
 * Environment and server identifiers are UUIDs in the public API. Router params are
 * strings, so reject malformed values before a feature can issue an API call.
 */
export function isUuid(value: string): boolean {
  return uuidPattern.test(value)
}

export function parseUuidParam<T extends 'environmentId' | 'serverId'>(
  name: T,
  params: Record<string, string>,
): Record<T, string> | false {
  const value = params[name]
  return value && isUuid(value)
    ? ({ [name]: value } as Record<T, string>)
    : false
}
