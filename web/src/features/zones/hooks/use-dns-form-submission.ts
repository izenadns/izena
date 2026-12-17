import { useLayoutEffect, useRef } from 'react'
import { useToast } from '@/components/feedback/use-toast'
import { dnsMutationError } from '../mutation-error'

/** Navigation or a scope change can remove a form or confirmation while its
 * request is in flight. Report the result without touching a new workflow. */
export function useDnsFormSubmission(resource: 'zone' | 'zone list' = 'zone') {
  const notify = useToast()
  const mounted = useRef(false)
  useLayoutEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  return async function submit<T>(
    request: () => Promise<T>,
    onSuccess: (value: T) => void,
  ) {
    if (!mounted.current) return
    let result: T
    try {
      result = await request()
    } catch (error) {
      // Mounted forms show the typed mutation error beside the draft.
      if (!mounted.current)
        notify({
          title: 'DNS request failed',
          description: dnsMutationError(error, resource, true),
        })
      return
    }
    if (mounted.current) onSuccess(result)
    else notify({ title: 'DNS request completed' })
  }
}
