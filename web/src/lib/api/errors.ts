import type * as api from '@/lib/api/openapi.gen'

type ProblemError = Pick<api.ProblemError, 'field' | 'message'>
type Problem = Pick<api.Problem, 'detail' | 'zone_grants_removed'> & {
  code?: string
  errors: ProblemError[]
}

type ApiErrorKind =
  | 'unauthenticated'
  | 'forbidden'
  | 'validation'
  | 'not-found'
  | 'transient'
  | 'unexpected'

export class ApiError extends Error {
  readonly status: number
  readonly code: string | undefined
  readonly zoneGrantsRemoved: boolean
  readonly kind: ApiErrorKind
  readonly fieldErrors: Readonly<Record<string, string>>

  constructor(status: number, problem: Problem | null) {
    super(problem?.detail || fallbackMessage(status))
    this.name = 'ApiError'
    this.status = status
    this.code = problem?.code
    this.zoneGrantsRemoved = problem?.zone_grants_removed === true
    this.kind = classifyStatus(status)
    this.fieldErrors = Object.fromEntries(
      (problem?.errors ?? [])
        .filter((item): item is ProblemError & { field: string } =>
          Boolean(item.field),
        )
        .map((item) => [item.field, item.message]),
    )
  }
}

function classifyStatus(status: number): ApiErrorKind {
  if (status === 401) return 'unauthenticated'
  if (status === 403) return 'forbidden'
  if (status === 404) return 'not-found'
  if (status === 400 || status === 409 || status === 422) return 'validation'
  if (status >= 500) return 'transient'
  return 'unexpected'
}

function fallbackMessage(status: number): string {
  if (status === 401)
    return 'Your session has ended. Sign in again to continue.'
  if (status === 403) return 'You do not have access to this resource.'
  if (status === 404) return 'The requested resource was not found.'
  if (status >= 500)
    return 'The service is temporarily unavailable. Try again shortly.'
  return 'The request could not be completed.'
}

function sanitizeProblem(value: unknown): Problem | null {
  if (!value || typeof value !== 'object') return null
  const candidate = value as Partial<api.Problem>
  if (
    typeof candidate.title === 'string' &&
    typeof candidate.detail === 'string' &&
    typeof candidate.status === 'number' &&
    Array.isArray(candidate.errors)
  ) {
    return {
      detail: candidate.detail,
      zone_grants_removed: candidate.zone_grants_removed === true,
      ...(typeof candidate.code === 'string' ? { code: candidate.code } : {}),
      errors: candidate.errors
        .filter((item) => Boolean(item && typeof item === 'object'))
        .map((item) => ({
          message:
            typeof item.message === 'string' ? item.message : 'Invalid value.',
          ...(typeof item.field === 'string' ? { field: item.field } : {}),
        })),
    }
  }
  return null
}

export function normalizeApiError(
  response: Pick<Response, 'status'>,
  payload: unknown,
): ApiError {
  return new ApiError(response.status, sanitizeProblem(payload))
}

export function isApiError(error: unknown): error is ApiError {
  return error instanceof ApiError
}

export function isUnauthorized(error: unknown): boolean {
  return isApiError(error) && error.status === 401
}

export function isReadDenied(error: unknown): boolean {
  return isApiError(error) && [401, 403, 404].includes(error.status)
}
