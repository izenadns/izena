import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import {
  FormSheet,
  FormSheetBody,
  FormSheetForm,
} from '@/components/forms/form-sheet'
import { useAppForm } from '@/components/forms/use-app-form'
import { Button } from '@/components/ui/button'
import { SheetFooter } from '@/components/ui/sheet'
import { type PersonalToken } from '@/features/identities/api'
import { TokenPermissionFields } from '@/features/identities/components/token-permission-fields'
import {
  type usePersonalTokens,
  useReplacePersonalTokenGrants,
} from '../queries'
import { TokenListError } from './token-list-error'
import { useStore } from '@tanstack/react-form'
import { useState } from 'react'
import {
  grantDraftsFromToken,
  personalTokenGrants,
  validateTokenPermissions,
} from '../personal-token-draft'

export function TokenGrantsSheet({
  token,
  tokens,
  userId,
  environments,
  onClose,
}: {
  token: PersonalToken
  tokens: ReturnType<typeof usePersonalTokens>
  userId: string
  environments: { id: string; name: string }[]
  onClose: () => void
}) {
  const replace = useReplacePersonalTokenGrants(userId)
  const readOnly = !tokens.isSuccess || tokens.fetchStatus !== 'idle'
  const [defaults] = useState(() => grantDraftsFromToken(token))
  const form = useAppForm({
    defaultValues: defaults,
    validators: {
      onChange: ({ value }) => validateTokenPermissions(value),
      onSubmit: ({ value }) => validateTokenPermissions(value),
    },
    onSubmit: async ({ value }) => {
      if (readOnly) return
      try {
        await replace.mutateAsync({
          tokenId: token.id,
          data: { grants: personalTokenGrants(value.allAccess, value.grants) },
        })
        onClose()
      } catch {
        // Keep the sheet open so the grants can be corrected or retried.
      }
    },
  })
  const submitting = useStore(form.store, (state) => state.isSubmitting)
  const close = () => {
    if (!submitting) onClose()
  }

  return (
    <FormSheet
      onOpenChange={(open) => {
        if (!open) close()
      }}
      title={`Edit ${token.name}`}
      closeDisabled={submitting}
      error={
        tokens.isError ? (
          <TokenListError retry={() => void tokens.refetch()} />
        ) : replace.isError ? (
          <MutationErrorAlert
            failed={replace.isError}
            error={replace.error}
            title="Permissions could not be saved"
            fallback="The permission change could not be confirmed. Refresh the token list before retrying."
          />
        ) : null
      }
    >
      <FormSheetForm onSubmit={() => form.handleSubmit()}>
        <form.AppForm>
          <form.FormFields>
            <FormSheetBody>
              <div className="grid gap-4">
                <form.Field name="allAccess">
                  {(accessField) => (
                    <form.Field name="grants" mode="array">
                      {(grantField) => (
                        <TokenPermissionFields
                          allAccess={accessField.state.value}
                          onAllAccessChange={accessField.handleChange}
                          grants={grantField.state.value}
                          onGrantsChange={grantField.handleChange}
                          environments={environments}
                          disabled={submitting}
                        />
                      )}
                    </form.Field>
                  )}
                </form.Field>
                <form.Subscribe selector={(state) => state.errors}>
                  {(errors) =>
                    errors.length ? (
                      <p role="alert" className="text-destructive text-[12px]">
                        {errors.join(' ')}
                      </p>
                    ) : null
                  }
                </form.Subscribe>
              </div>
            </FormSheetBody>
            <SheetFooter>
              <Button
                type="button"
                variant="secondary"
                onClick={close}
                disabled={submitting}
              >
                Cancel
              </Button>
              <form.SubmitButton disabled={submitting || readOnly}>
                Save permissions
              </form.SubmitButton>
            </SheetFooter>
          </form.FormFields>
        </form.AppForm>
      </FormSheetForm>
    </FormSheet>
  )
}
