import { useEffect, useState } from 'react'

// A hidden tab can sleep past a timer. Withhold expired data even if the
// refresh fails or the browser is offline.
export function useInventoryExpiry(
  expires: string | null | undefined,
  refetch: () => unknown,
) {
  const [expired, setExpired] = useState<string>()
  useEffect(() => {
    if (!expires) return
    const deadline = Date.parse(expires)
    const check = () => {
      if (Date.now() >= deadline) {
        setExpired(expires)
        void refetch()
      }
    }
    const timer = window.setTimeout(check, Math.max(0, deadline - Date.now()))
    document.addEventListener('visibilitychange', check)
    return () => {
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', check)
    }
  }, [expires, refetch])
  return Boolean(expires && expired === expires)
}
