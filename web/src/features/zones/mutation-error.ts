import { MissingCsrfTokenError } from '@/lib/api/client'
import { isApiError } from '@/lib/api/errors'

export function dnsEditConflict(error: unknown) {
  return (
    isApiError(error) &&
    (error.code === 'dns_member_conflict' ||
      error.code === 'dns_version_mismatch')
  )
}

export function dnsNotDispatched(error: unknown) {
  return (
    isApiError(error) &&
    ['dns_not_dispatched', 'provider_busy', 'provider_rate_limited'].includes(
      error.code ?? '',
    )
  )
}

/** A transport failure can follow a successful write. Only a known rejection
 * or a request stopped before dispatch is safe to repeat without a read. */
export function dnsMutationError(
  error: unknown,
  resource: 'zone' | 'zone list' = 'zone',
  hideDetails = false,
) {
  if (error instanceof MissingCsrfTokenError) return error.message
  const problem = isApiError(error) ? error : undefined
  const grants =
    hideDetails && problem?.zoneGrantsRemoved
      ? ' Selected zone grants were removed.'
      : ''
  if (problem && dnsNotDispatched(problem)) {
    if (!hideDetails) return problem.message
    const message =
      problem.code === 'provider_rate_limited'
        ? 'The DNS provider declined the request because of its rate limit.'
        : 'The operation stopped before submission to the DNS provider.'
    return message + grants
  }
  if (problem && problem.kind !== 'transient')
    return hideDetails ? 'The request failed.' + grants : problem.message

  let message = 'The request failed.'
  if (problem?.status === 503)
    message = 'The service is temporarily unavailable.'
  if (problem?.status === 504) message = 'The DNS provider timed out.'
  if (problem?.code && !hideDetails) message = problem.message
  if (!/[.!?]$/.test(message)) message += '.'
  return `${message} The change may have taken effect. Refresh the ${resource} before trying again.${grants}`
}
