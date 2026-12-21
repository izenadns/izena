/** Keep redirect targets inside the current origin. */
export function sanitizeLocalRedirect(value: unknown): string {
  if (
    typeof value !== 'string' ||
    !value.startsWith('/') ||
    value.startsWith('//') ||
    hasUnsafePathCharacters(value)
  ) {
    return '/'
  }
  return value
}

/** Authentication must return to product content, never another terminal auth screen. */
export function sanitizePostAuthRedirect(value: unknown): string {
  const local = sanitizeLocalRedirect(value)
  try {
    const pathname = decodeURIComponent(
      new URL(local, 'https://app.invalid').pathname,
    )
    if (pathname.startsWith('//') || hasUnsafePathCharacters(pathname))
      return '/'
    const normalized = new URL(pathname, 'https://app.invalid').pathname
    for (const prefix of [
      '/auth',
      '/session',
      '/token',
      '/callback',
      '/logout',
      '/approval',
      '/device',
      '/keys',
      '/userinfo',
      '/.well-known',
      '/api',
      '/health',
      '/healthz',
      '/readyz',
      '/debug',
      '/metrics',
      '/static',
      '/theme',
    ]) {
      if (normalized === prefix || normalized.startsWith(prefix + '/'))
        return '/'
    }
    return local
  } catch {
    return '/'
  }
}

function hasUnsafePathCharacters(value: string): boolean {
  for (const character of value) {
    const codePoint = character.codePointAt(0) ?? 0
    if (character === '\\' || codePoint <= 0x1f || codePoint === 0x7f)
      return true
  }
  return false
}
