import { isApiError } from '@/lib/api/errors'

export function accessError(error: unknown, fallbackTitle: string) {
  const problem = isApiError(error) ? error : null
  const interrupted = problem?.kind === 'transient' && !problem.code
  const unconfirmed =
    interrupted || problem?.code === 'authorization_write_unconfirmed'
  return {
    title: unconfirmed ? 'Access change unconfirmed' : fallbackTitle,
    error: interrupted ? null : problem,
    fallback: interrupted
      ? 'The result could not be confirmed. Check current access before trying again.'
      : 'The request could not be completed.',
  }
}
