import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import {
  FormSheet,
  FormSheetBody,
  FormSheetForm,
} from '@/components/forms/form-sheet'
import { useAppForm } from '@/components/forms/use-app-form'
import { Button } from '@/components/ui/button'
import { SheetFooter } from '@/components/ui/sheet'
import { useStore } from '@tanstack/react-form'
import type { GlobalServiceAccount } from '../api'
import {
  useCreateIdentityServiceAccount,
  useUpdateIdentityServiceAccount,
} from '../queries'

export function ServiceAccountFormSheet({
  account,
  onClose,
}: {
  account?: GlobalServiceAccount | undefined
  onClose: () => void
}) {
  const create = useCreateIdentityServiceAccount()
  const update = useUpdateIdentityServiceAccount()
  const form = useAppForm({
    defaultValues: {
      name: account?.name ?? '',
      description: account?.description ?? '',
    },
    onSubmit: async ({ value, formApi }) => {
      try {
        if (account) {
          const body = {
            ...(formApi.getFieldMeta('name')?.isDirty
              ? { name: value.name }
              : {}),
            ...(formApi.getFieldMeta('description')?.isDirty
              ? { description: value.description }
              : {}),
          }
          if (Object.keys(body).length) {
            await update.mutateAsync({
              serviceAccountId: account.id,
              data: body,
            })
          }
        } else await create.mutateAsync({ data: value })
        onClose()
      } catch {
        /* keep editable */
      }
    },
  })
  const error = create.error ?? update.error
  const pending = useStore(form.store, (state) => state.isSubmitting)
  const close = () => {
    if (!pending) onClose()
  }
  return (
    <FormSheet
      open
      onOpenChange={(open) => {
        if (!open) close()
      }}
      closeDisabled={pending}
      title={account ? 'Edit service account' : 'Create service account'}
      error={
        error ? (
          <MutationErrorAlert
            failed={Boolean(error)}
            error={error}
            title="Request rejected"
            fallback="The request could not be completed."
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
                    !value.trim() ? 'A name is required.' : undefined,
                }}
              >
                {(field) => <field.TextField label="Name" autoComplete="off" />}
              </form.AppField>
              <form.AppField name="description">
                {(field) => (
                  <field.TextField label="Description" autoComplete="off" />
                )}
              </form.AppField>
            </FormSheetBody>
            <SheetFooter>
              <Button
                type="button"
                variant="outline"
                onClick={close}
                disabled={pending}
              >
                Cancel
              </Button>
              <form.SubmitButton>
                {account ? 'Save changes' : 'Create service account'}
              </form.SubmitButton>
            </SheetFooter>
          </form.FormFields>
        </form.AppForm>
      </FormSheetForm>
    </FormSheet>
  )
}
