import type { ReactNode } from 'react'

import { Label } from '@/components/ui/label'
import { fieldMessageIds } from './field-message-ids'

export function FieldShell({
  fieldId,
  label,
  description,
  error,
  children,
}: {
  fieldId: string
  label: ReactNode
  description?: ReactNode
  error?: ReactNode
  children: ReactNode
}) {
  const { descriptionId, errorId } = fieldMessageIds(
    fieldId,
    description,
    error,
  )

  return (
    <div className="field-stack" data-invalid={error ? true : undefined}>
      <Label htmlFor={fieldId}>{label}</Label>
      {children}
      {description ? (
        <p id={descriptionId} className="form-description">
          {description}
        </p>
      ) : null}
      {error ? (
        <p id={errorId} className="field-error" role="alert">
          {error}
        </p>
      ) : null}
    </div>
  )
}
