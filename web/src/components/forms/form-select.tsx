import { useStore } from '@tanstack/react-form'
import { useState, type ComponentProps } from 'react'
import { Select } from '@/components/ui/select'
import { useFormContext } from './form-context'

export function FormSelect({
  disabled = false,
  ...props
}: Omit<
  ComponentProps<typeof Select>,
  'open' | 'defaultOpen' | 'onOpenChange'
>) {
  const form = useFormContext()
  const submitting = useStore(form.store, (state) => state.isSubmitting)
  const [open, setOpen] = useState(false)
  const locked = disabled || submitting
  return (
    <Select
      {...props}
      disabled={locked}
      open={open && !locked}
      onOpenChange={setOpen}
    />
  )
}
