import type { ReactNode } from 'react'
import { useFormContext } from './form-context'

export function FormFields({
  children,
  disabled = false,
}: {
  children: ReactNode
  disabled?: boolean
}) {
  const form = useFormContext()
  return (
    <form.Subscribe selector={(state) => state.isSubmitting}>
      {(submitting) => (
        <fieldset className="contents" disabled={disabled || submitting}>
          {children}
        </fieldset>
      )}
    </form.Subscribe>
  )
}
