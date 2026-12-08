import { useEffect, useState } from 'react'

/** Periodic epoch-millisecond clock for pure relative-time formatting. */
export function useNow(intervalMs = 30_000): number {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const timer = window.setInterval(
      () => setNow(Date.now()),
      Math.max(1_000, intervalMs),
    )
    return () => window.clearInterval(timer)
  }, [intervalMs])
  return now
}
