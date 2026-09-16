import type { ReactNode } from 'react'

export function fieldMessageIds(
  fieldId: string,
  description?: ReactNode,
  error?: ReactNode,
) {
  return {
    descriptionId: description ? `${fieldId}-description` : undefined,
    errorId: error ? `${fieldId}-error` : undefined,
  }
}
