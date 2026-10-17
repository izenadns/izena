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
  onClose,
}: {
  environment: Environment | undefined
  onClose: () => void
}) {
  const create = useCreateEnvironment()
  const update = useUpdateEnvironment()
  const editing = environment !== undefined
  const form = useAppForm({
    defaultValues: {
      name: environment?.name ?? '',
    },
    onSubmit: async ({ value }) => {
      try {
        if (environment)
          await update.mutateAsync({
            environmentId: environment.id,
            data: value,
          })
        else await create.mutateAsync({ data: value })
        onClose()
      } catch {
        // Keep the draft editable; the mutation error is rendered below.
      }
    },
  })
  const mutation = editing ? update : create
  const error = mutation.error instanceof ApiError ? mutation.error : undefined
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
        mutation.isError ? (
          <MutationErrorAlert
            failed={mutation.isError}
            error={mutation.error}
            title="Request rejected"
            fallback="The environment request could not be completed. Refresh the list before retrying."
          />
        ) : null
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
              <form.SubmitButton>
                {editing ? 'Save changes' : 'Create environment'}
              </form.SubmitButton>
            </SheetFooter>
          </form.FormFields>
        </form.AppForm>
      </FormSheetForm>
    </FormSheet>
  )
}
