import { MissingCsrfTokenError } from '@/lib/api/client'
import { isApiError } from '@/lib/api/errors'

export function dnsNotDispatched(error: unknown) {
  return isApiError(error) && error.code === 'dns_not_dispatched'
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
  if (problem && dnsNotDispatched(problem))
    return hideDetails
      ? 'The operation stopped before submission to the DNS provider.'
      : problem.message
  if (problem && problem.kind !== 'transient')
    return hideDetails ? 'The request failed.' : problem.message

  let message = 'The request failed.'
  if (problem?.status === 503)
    message = 'The service is temporarily unavailable.'
  if (problem?.status === 504) message = 'The DNS provider timed out.'
  if (problem?.code && !hideDetails) message = problem.message
  if (!/[.!?]$/.test(message)) message += '.'
  return `${message} The change may have taken effect. Refresh the ${resource} before trying again.`
}
