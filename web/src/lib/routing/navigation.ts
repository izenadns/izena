/** Keep redirect targets inside the current Izena origin. */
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
      new URL(local, 'https://izena.invalid').pathname,
    )
    return pathname === '/auth' ||
      pathname.startsWith('/auth/') ||
      pathname === '/session' ||
      pathname.startsWith('/session/')
      ? '/'
      : local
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
