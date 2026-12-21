import type { ReactNode } from 'react'
import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import {
  FormSheet,
  FormSheetBody,
  FormSheetForm,
} from '@/components/forms/form-sheet'
import { useAppForm } from '@/components/forms/use-app-form'
import { Button } from '@/components/ui/button'
import { SheetFooter } from '@/components/ui/sheet'
import { ApiError } from '@/lib/api/errors'
import type { Environment } from '../api'
import { useCreateEnvironment, useUpdateEnvironment } from '../queries'

export function EnvironmentFormSheet({
  environment,
  readOnly,
  refreshError,
  onClose,
}: {
  environment: Environment | undefined
  readOnly: boolean
  refreshError: ReactNode
  onClose: () => void
}) {
  const create = useCreateEnvironment()
  const update = useUpdateEnvironment()
  const editing = environment !== undefined
  const mutation = editing ? update : create
  const error = mutation.error instanceof ApiError ? mutation.error : undefined
  const unconfirmed = !editing && error?.kind === 'transient'
  const form = useAppForm({
    defaultValues: {
      name: environment?.name ?? '',
    },
    onSubmit: async ({ value }) => {
      if (readOnly || unconfirmed) return
      try {
        if (environment)
          await update.mutateAsync(
            {
              environmentId: environment.id,
              data: value,
            },
            { onSuccess: onClose },
          )
        else await create.mutateAsync({ data: value }, { onSuccess: onClose })
      } catch {
        // Keep the draft and show the result in the sheet.
      }
    },
  })
  const close = () => {
    if (mutation.isPending) return
    mutation.reset()
    onClose()
  }

  return (
    <FormSheet
      open
      onOpenChange={(open) => !open && close()}
      title={editing ? 'Edit environment' : 'Create environment'}
      closeDisabled={mutation.isPending}
      error={
        (mutation.isError || refreshError) && (
          <>
            <MutationErrorAlert
              failed={mutation.isError}
              error={unconfirmed ? undefined : mutation.error}
              title={unconfirmed ? 'Creation unconfirmed' : 'Request rejected'}
              fallback="Check the environment list before trying again."
            />
            {refreshError}
          </>
        )
      }
    >
      <FormSheetForm onSubmit={() => form.handleSubmit()}>
        <form.AppForm>
          <form.FormFields>
            <FormSheetBody>
              <form.AppField
                name="name"
                validators={{
                  onChange: ({ value }) =>
                    !value.trim() ? 'Enter an environment name.' : undefined,
                }}
              >
                {(field) => (
                  <field.TextField
                    label="Name"
                    readOnly={unconfirmed}
                    autoComplete="organization"
                    error={error?.fieldErrors.name}
                  />
                )}
              </form.AppField>
            </FormSheetBody>
            <SheetFooter>
              <Button
                type="button"
                variant="outline"
                onClick={close}
                disabled={mutation.isPending}
              >
                Cancel
              </Button>
              <form.SubmitButton disabled={readOnly || unconfirmed}>
                {editing ? 'Save changes' : 'Create environment'}
              </form.SubmitButton>
            </SheetFooter>
          </form.FormFields>
        </form.AppForm>
      </FormSheetForm>
    </FormSheet>
  )
}
