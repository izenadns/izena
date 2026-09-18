import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import {
  FormSheet,
  FormSheetBody,
  FormSheetForm,
} from '@/components/forms/form-sheet'
import { useAppForm } from '@/components/forms/use-app-form'
import { Button } from '@/components/ui/button'
import { SheetFooter } from '@/components/ui/sheet'
import type { Session } from '@/features/auth/api'
import {
  validatePassword,
  validatePasswordConfirmation,
} from '@/features/auth/password-policy'
import {
  useCreateUser,
  useResetUserPassword,
  useUpdateUser,
} from '@/features/users/queries'
import { ApiError } from '@/lib/api/errors'
import type { User, UserCreateRequest } from '../api'

export function UserFormSheet({
  mode,
  user,
  onClose,
  session,
}: {
  mode: 'create' | 'edit' | 'reset'
  session: Session
  user: User | undefined
  onClose: () => void
}) {
  const create = useCreateUser()
  const update = useUpdateUser()
  const reset = useResetUserPassword()
  const passwordPolicy = session.password_policy
  const enabledProviderKinds = session.enabled_identity_providers
  const editing = mode === 'edit'
  const resetting = mode === 'reset'
  const title =
    mode === 'create'
      ? 'Create user'
      : mode === 'edit'
        ? 'Edit user'
        : 'Reset password'
  const form = useAppForm({
    defaultValues: {
      email: '',
      display_name: editing ? (user?.display_name ?? '') : '',
      password: '',
      confirmation: '',
      identity_provider: (enabledProviderKinds[0] ??
        'local') as UserCreateRequest['identity_provider'],
    },
    validators: {
      onChange: ({ value }) =>
        resetting ? validatePasswordConfirmation(value) : undefined,
    },
    onSubmit: async ({ value, formApi }) => {
      try {
        if (mode === 'create') {
          const { email, display_name, password, identity_provider } = value
          await create.mutateAsync({
            data: {
              email,
              display_name,
              identity_provider,
              ...(identity_provider === 'local' ? { password } : {}),
            },
          })
        } else if (mode === 'edit' && user) {
          if (formApi.getFieldMeta('display_name')?.isDirty) {
            await update.mutateAsync({
              userId: user.id,
              data: { display_name: value.display_name },
            })
          }
        } else if (mode === 'reset' && user) {
          await reset.mutateAsync({
            userId: user.id,
            data: { password: value.password },
          })
        }
        close()
      } catch {
        // The mutation error is rendered below and the form remains editable.
      }
    },
  })
  const mutation = mode === 'create' ? create : mode === 'edit' ? update : reset
  const apiError =
    mutation.error instanceof ApiError ? mutation.error : undefined
  const close = () => {
    if (mutation.isPending) return
    mutation.reset()
    onClose()
  }

  return (
    <FormSheet
      open
      onOpenChange={(open) => {
        if (!open) close()
      }}
      title={title}
      closeDisabled={mutation.isPending}
      error={
        mutation.isError ? (
          <MutationErrorAlert
            failed={mutation.isError}
            error={mutation.error}
            title="Request rejected"
            fallback="The result could not be confirmed. Check the user before retrying."
          />
        ) : null
      }
    >
      <FormSheetForm onSubmit={() => form.handleSubmit()}>
        <form.AppForm>
          <form.FormFields>
            <FormSheetBody>
              {!resetting ? (
                <>
                  {mode === 'create' ? (
                    <>
                      <form.AppField name="identity_provider">
                        {(field) => (
                          <field.SelectField
                            label="Authentication source"
                            options={enabledProviderKinds.map((provider) => ({
                              value: provider,
                              label:
                                provider === 'local'
                                  ? 'Local'
                                  : provider === 'oidc'
                                    ? 'OIDC'
                                    : provider === 'ldap'
                                      ? 'LDAP'
                                      : 'Unavailable',
                            }))}
                          />
                        )}
                      </form.AppField>
                      <form.AppField
                        name="email"
                        validators={{
                          onChange: ({ value }) =>
                            !value.includes('@')
                              ? 'Enter a valid email address.'
                              : undefined,
                        }}
                      >
                        {(field) => (
                          <field.TextField
                            label="Email"
                            type="email"
                            autoComplete="email"
                            error={apiError?.fieldErrors.email}
                          />
                        )}
                      </form.AppField>
                    </>
                  ) : null}
                  <form.AppField
                    name="display_name"
                    validators={{
                      onChange: ({ value }) =>
                        !value.trim() ? 'Enter a display name.' : undefined,
                    }}
                  >
                    {(field) => (
                      <field.TextField
                        label="Display name"
                        autoComplete="name"
                        error={apiError?.fieldErrors.display_name}
                      />
                    )}
                  </form.AppField>
                  {mode === 'create' ? (
                    <form.Subscribe
                      selector={(state) => state.values.identity_provider}
                    >
                      {(provider) =>
                        provider === 'local' ? (
                          <form.AppField
                            name="password"
                            validators={{
                              onChange: ({ value }) =>
                                validatePassword(value, passwordPolicy),
                            }}
                          >
                            {(field) => (
                              <field.TextField
                                label="Temporary password"
                                type="password"
                                autoComplete="new-password"
                                maxLength={passwordPolicy.max_length}
                                error={apiError?.fieldErrors.password}
                                description="The user will be required to change it after sign-in."
                              />
                            )}
                          </form.AppField>
                        ) : null
                      }
                    </form.Subscribe>
                  ) : null}
                </>
              ) : (
                <>
                  <form.AppField
                    name="password"
                    validators={{
                      onChange: ({ value }) =>
                        validatePassword(value, passwordPolicy),
                    }}
                  >
                    {(field) => (
                      <field.TextField
                        label="New password"
                        type="password"
                        autoComplete="new-password"
                        maxLength={passwordPolicy.max_length}
                        error={apiError?.fieldErrors.password}
                      />
                    )}
                  </form.AppField>
                  <form.AppField name="confirmation">
                    {(field) => (
                      <field.TextField
                        label="Confirm password"
                        type="password"
                        autoComplete="new-password"
                      />
                    )}
                  </form.AppField>
                </>
              )}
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
              <form.SubmitButton
                disabled={
                  mode === 'create' && enabledProviderKinds.length === 0
                }
              >
                {mode === 'reset'
                  ? 'Reset password'
                  : mode === 'edit'
                    ? 'Save changes'
                    : 'Create user'}
              </form.SubmitButton>
            </SheetFooter>
          </form.FormFields>
        </form.AppForm>
      </FormSheetForm>
    </FormSheet>
  )
}
