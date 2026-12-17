import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'

import { Button } from '@/components/ui/button'
import { ToastContext, type ToastMessage } from './toast-context'

/** Brief completion feedback; persistent operational state stays in the page. */
export function ToastProvider({ children }: { children: ReactNode }) {
  const [message, setMessage] = useState<ToastMessage | null>(null)
  const notify = useCallback((next: ToastMessage) => {
    setMessage({ ...next })
  }, [])
  useEffect(() => {
    if (!message) return
    const timeout = window.setTimeout(() => setMessage(null), 5000)
    return () => window.clearTimeout(timeout)
  }, [message])
  return (
    <ToastContext value={notify}>
      {children}
      {createPortal(
        <div
          className="fixed right-4 bottom-4 z-60 w-[360px] max-w-[calc(100vw-2rem)]"
          role="status"
          aria-live="polite"
          aria-atomic="true"
        >
          {message ? (
            <div
              className="border-primary bg-surface text-foreground pointer-events-auto flex items-start justify-between gap-3 border p-4"
              onPointerDown={(event) => event.stopPropagation()}
            >
              <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                <p className="text-[13px] font-semibold">{message.title}</p>
                {message.description ? (
                  <p className="text-text-muted mt-1 text-[12px]">
                    {message.description}
                  </p>
                ) : null}
              </div>
              <Button
                variant="outline"
                size="compact"
                onClick={() => setMessage(null)}
              >
                Close
              </Button>
            </div>
          ) : null}
        </div>,
        document.body,
      )}
    </ToastContext>
  )
}
