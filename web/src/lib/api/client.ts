import { ApiError, normalizeApiError } from '@/lib/api/errors'

let csrfToken: string | null = null

export type ErrorType<_Error> = ApiError

const unsafeMethods = new Set(['DELETE', 'PATCH', 'POST', 'PUT'])

export class MissingCsrfTokenError extends Error {
  constructor() {
    super('A fresh session is required before this action can be submitted.')
    this.name = 'MissingCsrfTokenError'
  }
}

export function setCsrfToken(token: string): void {
  csrfToken = token
}

export function getCsrfToken(): string | null {
  return csrfToken
}

export function clearCsrfToken(): void {
  csrfToken = null
}

function isAbortError(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'name' in error &&
    (error as { name?: unknown }).name === 'AbortError'
  )
}

export async function apiFetch<T>(
  url: string,
  options: RequestInit = {},
): Promise<T> {
  const headers = new Headers(options.headers)
  const method = (options.method ?? 'GET').toUpperCase()
  if (unsafeMethods.has(method)) {
    if (!csrfToken) throw new MissingCsrfTokenError()
    headers.set('X-CSRF-Token', csrfToken)
  }

  let response: Response
  try {
    response = await globalThis.fetch(url, {
      ...options,
      headers,
      mode: 'same-origin',
      credentials: 'same-origin',
      redirect: 'error',
    })
    if (response.ok) {
      if (
        unsafeMethods.has(method) &&
        (response.status === 202 || response.status === 204)
      )
        return undefined as T
      return await response.json()
    }
  } catch (error) {
    if (options.signal?.aborted || isAbortError(error)) throw error
    throw new ApiError(503, null)
  }

  if (response.status === 401) clearCsrfToken()
  const problem: unknown = await response.json().catch((error: unknown) => {
    if (options.signal?.aborted || isAbortError(error)) throw error
    return null
  })
  throw normalizeApiError(response, problem)
}
