import { useEffect, useState } from 'react'

/** Trailing-edge debounce. Pass a primitive or an intentionally stable value. */
export function useDebouncedValue<T>(value: T, delayMs = 300): T {
  const [debouncedValue, setDebouncedValue] = useState(value)
  useEffect(() => {
    const timer = setTimeout(
      () => setDebouncedValue(() => value),
      Math.max(0, delayMs),
    )
    return () => clearTimeout(timer)
  }, [value, delayMs])
  return debouncedValue
}
