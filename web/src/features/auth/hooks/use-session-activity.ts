import { useEffect, useRef } from 'react'
import { useQueryClient } from '@tanstack/react-query'

import { recordSessionActivity } from '@/lib/api/openapi.gen'
import { queryKeys } from '@/lib/query/query-keys'
import type { Session } from '../api'

/** Report interaction separately from passive session and resource polling. */
export function useSessionActivity(
  session: Session | undefined,
  enabled: boolean,
) {
  const queryClient = useQueryClient()
  const latest = useRef(session)

  useEffect(() => {
    latest.current = session
  }, [session])

  const lastSent = useRef(0)
  const csrf = session?.csrf_token
  useEffect(() => {
    if (!enabled || !csrf) return
    const queryKey = queryKeys.auth.session
    let pending: AbortController | undefined
    const report = () => {
      const current = latest.current
      if (
        document.visibilityState !== 'visible' ||
        pending ||
        current?.csrf_token !== csrf
      )
        return
      const now = Date.now()
      const remaining = Date.parse(current.idle_expires_at) - now
      if (!Number.isFinite(remaining)) return
      const interval = Math.min(30_000, Math.max(250, remaining / 3))
      if (now - lastSent.current < interval) return
      lastSent.current = now
      const controller = new AbortController()
      pending = controller
      void recordSessionActivity({
        signal: controller.signal,
      })
        .then((lifetime) => {
          if (controller.signal.aborted) return
          // A passive check can reject or replace the binding while this
          // report is in flight. Never restore an old session on completion.
          const expires = Date.parse(lifetime.idle_expires_at)
          const cached = queryClient.getQueryState<Session>(queryKey)
          if (
            cached?.status !== 'success' ||
            cached.data?.csrf_token !== csrf ||
            !Number.isFinite(expires) ||
            Date.parse(cached.data.idle_expires_at) >= expires
          )
            return
          queryClient.setQueryData<Session>(queryKey, {
            ...cached.data,
            idle_expires_at: lifetime.idle_expires_at,
          })
        })
        .catch(() => {
          if (!controller.signal.aborted)
            void queryClient.invalidateQueries({ queryKey })
        })
        .finally(() => {
          if (pending === controller) pending = undefined
        })
    }
    const interacted = (event: Event) => {
      if (event.isTrusted) report()
    }
    const events = [
      'pointerdown',
      'pointermove',
      'keydown',
      'wheel',
      'touchstart',
    ] as const
    for (const event of events)
      window.addEventListener(event, interacted, { passive: true })
    return () => {
      for (const event of events) window.removeEventListener(event, interacted)
      pending?.abort()
    }
    // Deadline updates do not represent interaction and must not restart reporting.
  }, [enabled, queryClient, csrf])
}
