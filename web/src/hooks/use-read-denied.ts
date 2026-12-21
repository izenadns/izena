import { useState } from 'react'
import { isReadDenied } from '@/lib/api/errors'

// Query retains the last data across errors. A failed retry must not
// reveal a result that a newer access check already withdrew.
export function useReadDenied(query: { error: unknown; isSuccess: boolean }) {
  const [denied, setDenied] = useState(false)
  if (denied && query.isSuccess) setDenied(false)
  if (!denied && isReadDenied(query.error)) setDenied(true)
  return denied
}
