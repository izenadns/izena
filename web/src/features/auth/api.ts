import { clearCsrfToken, getCsrfToken, setCsrfToken } from '@/lib/api/client'
import { isUnauthorized, normalizeApiError } from '@/lib/api/errors'
import * as api from '@/lib/api/openapi.gen'
export type Session = api.Session

export async function getSession(signal?: AbortSignal): Promise<Session> {
  const session = await api.getSession(signal ? { signal } : {})
  setCsrfToken(session.csrf_token)
  return session
}
export async function changePassword(newPassword: string): Promise<void> {
  await api.changeMyPassword({ new_password: newPassword })
}
export async function logoutSession(): Promise<
  'signed_out' | 'logout_incomplete' | 'expired'
> {
  let token: string
  try {
    token = getCsrfToken() ?? (await getSession()).csrf_token
  } catch (error) {
    if (isUnauthorized(error)) return 'expired'
    throw error
  }
  const response = await globalThis.fetch('/auth/logout', {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'X-CSRF-Token': token,
    },
  })
  if (response.ok || response.status === 303) {
    clearCsrfToken()
    return 'signed_out'
  }
  if (response.status === 401) {
    clearCsrfToken()
    return 'expired'
  }
  const problem: Partial<api.Problem> | null = await response
    .json()
    .catch(() => null)
  if (response.status === 503 && problem?.code === 'dex_revocation_failed') {
    clearCsrfToken()
    return 'logout_incomplete'
  }
  if (response.status === 403) clearCsrfToken()
  throw normalizeApiError(response, problem)
}
