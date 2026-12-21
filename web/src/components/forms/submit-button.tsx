import type { ComponentProps } from 'react'
import { useFormContext } from './form-context'
import { Button } from '@/components/ui/button'
export function SubmitButton({
  children = 'Save',
  ...props
}: ComponentProps<typeof Button>) {
  const form = useFormContext()
  return (
    <form.Subscribe
      selector={(state) => ({
        canSubmit: state.canSubmit,
        isSubmitting: state.isSubmitting,
      })}
    >
      {({ canSubmit, isSubmitting }) => (
        <Button
          {...props}
          type="submit"
          aria-busy={isSubmitting || undefined}
          disabled={props.disabled || isSubmitting || !canSubmit}
        >
          {isSubmitting ? 'Saving…' : children}
        </Button>
      )}
    </form.Subscribe>
  )
}
