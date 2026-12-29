import { useLogoutAction } from '@/contexts/logout'
import { Button } from '@/components/ui/button'
import { useAppForm } from '@/components/forms/use-app-form'
import {
  AuthFrame,
  AuthNotice,
  AuthPanel,
} from '@/features/auth/components/auth-frame'
import { useChangePassword } from '@/features/auth/hooks/use-change-password'
import {
  type PasswordPolicy,
  validatePassword,
  validatePasswordConfirmation,
} from '@/features/auth/password-policy'
import { ApiError } from '@/lib/api/errors'

export function PasswordChangeForm({
  returnTo,
  passwordPolicy,
}: {
  returnTo: string
  passwordPolicy: PasswordPolicy
}) {
  const logoutMutation = useLogoutAction()
  const mutation = useChangePassword(returnTo)
  const form = useAppForm({
    defaultValues: { password: '', confirmation: '' },
    validators: {
      onChange: ({ value }) => validatePasswordConfirmation(value),
    },
    onSubmit: async ({ value }) => {
      try {
        await mutation.mutateAsync(value.password)
      } catch {
        // The mutation owns the visible error and session recovery.
      }
    },
  })

  return (
    <AuthFrame>
      <AuthPanel title="Set a new password">
        {logoutMutation.isError && (
          <AuthNotice
            title="Sign out could not be completed."
            body={
              <Button
                variant="outline"
                type="button"
                disabled={mutation.isPending}
                onClick={() => logoutMutation.mutate()}
              >
                Try signing out again
              </Button>
            }
          />
        )}
        {mutation.isError ? (
          <AuthNotice
            title="Password not changed"
            body={
              mutation.error instanceof ApiError &&
              mutation.error.code === 'invalid_password'
                ? 'Choose a different password that meets the password requirements.'
                : mutation.error instanceof ApiError
                  ? mutation.error.message
                  : 'The password was rejected. Try again.'
            }
          />
        ) : null}
        <form
          className="grid gap-4 p-6"
          onSubmit={(event) => {
            event.preventDefault()
            void form.handleSubmit()
          }}
        >
          <form.AppForm>
            <form.FormFields>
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
                    error={
                      mutation.error instanceof ApiError
                        ? mutation.error.fieldErrors.new_password
                        : undefined
                    }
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
              <form.SubmitButton width="full">
                Save new password
              </form.SubmitButton>
            </form.FormFields>
          </form.AppForm>
        </form>
      </AuthPanel>
    </AuthFrame>
  )
}
