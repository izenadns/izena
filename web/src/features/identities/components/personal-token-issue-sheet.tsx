import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import {
  FormSheet,
  FormSheetBody,
  FormSheetForm,
} from '@/components/forms/form-sheet'
import { useAppForm } from '@/components/forms/use-app-form'
import { Button } from '@/components/ui/button'
import { SheetFooter } from '@/components/ui/sheet'
import { environmentCatalogQueryOptions } from '@/features/environments/queries'
import { useStore } from '@tanstack/react-form'
import { useQuery } from '@tanstack/react-query'
import { useOneTimeCredential } from '../hooks/use-one-time-credential'
import {
  newGrantDraft,
  personalTokenGrants,
  validatePersonalTokenDraft,
} from '../personal-token-draft'
import {
  useIssuePersonalToken,
  usePersonalTokens,
  useSetPersonalTokenStatus,
} from '../queries'
import { OneTimeCredentialDetails } from './one-time-credential-details'
import { TokenPermissionFields } from './token-permission-fields'

export function PersonalTokenIssueSheet({
  userId,
  open,
  onClose,
  mutationPending,
}: {
  userId: string
  open: boolean
  onClose: () => void
  mutationPending: boolean
}) {
  const environments = useQuery(environmentCatalogQueryOptions())
  const tokens = usePersonalTokens(userId)
  const issue = useIssuePersonalToken(userId)
  const setStatus = useSetPersonalTokenStatus(userId)
  const { pending, protectedWork, secret, issueCredential, acknowledge } =
    useOneTimeCredential(issue, mutationPending || setStatus.isPending)
  const secretStatus = tokens.data?.find(
    (token) => token.id === secret?.id,
  )?.status
  const secretDisabled = secretStatus !== undefined && secretStatus !== 'active'
  const form = useAppForm({
    defaultValues: {
      name: '',
      allAccess: false,
      grants: [newGrantDraft()],
    },
    validators: {
      onChange: ({ value }) => validatePersonalTokenDraft(value),
    },
    onSubmit: async ({ value }) => {
      await issueCredential({
        data: {
          name: value.name.trim(),
          grants: personalTokenGrants(value.allAccess, value.grants),
        },
      })
    },
  })
  const allAccess = useStore(form.store, (state) => state.values.allAccess)

  return (
    <FormSheet
      open={open}
      onOpenChange={(open) => {
        if (!open && !protectedWork) onClose()
      }}
      title={secret ? 'Token issued' : 'Issue personal token'}
      closeDisabled={protectedWork}
      error={
        issue.isError ? (
          <MutationErrorAlert
            failed={issue.isError}
            error={issue.error}
            title="Token issuance failed"
            fallback="The token could not be issued."
          />
        ) : secret && setStatus.isError ? (
          <MutationErrorAlert
            failed={setStatus.isError}
            error={setStatus.error}
            title="Token status could not be changed"
            fallback="Refresh the token list before retrying; the operation could not be confirmed."
          />
        ) : null
      }
    >
      {secret ? (
        <>
          <FormSheetBody>
            <OneTimeCredentialDetails credential={secret} />
          </FormSheetBody>
          <SheetFooter>
            <Button
              variant="secondary"
              disabled={pending}
              onClick={() => {
                acknowledge()
                setStatus.reset()
                onClose()
                form.reset()
              }}
            >
              I stored it
            </Button>
            <Button
              variant="destructive"
              disabled={pending || secretDisabled}
              onClick={() =>
                setStatus.mutate({ tokenId: secret.id, enabled: false })
              }
            >
              {secretDisabled ? 'Disabled' : 'Disable this token'}
            </Button>
          </SheetFooter>
        </>
      ) : (
        <FormSheetForm onSubmit={() => form.handleSubmit()}>
          <form.AppForm>
            <form.FormFields disabled={pending}>
              <FormSheetBody>
                <div className="grid gap-4">
                  <form.AppField name="name">
                    {(field) => (
                      <field.TextField label="Token name" autoComplete="off" />
                    )}
                  </form.AppField>
                  <form.Field name="allAccess">
                    {(accessField) => (
                      <form.Field name="grants" mode="array">
                        {(grantField) => (
                          <TokenPermissionFields
                            allAccess={accessField.state.value}
                            onAllAccessChange={accessField.handleChange}
                            grants={grantField.state.value}
                            onGrantsChange={grantField.handleChange}
                            environments={environments.data?.items ?? []}
                            disabled={pending}
                          />
                        )}
                      </form.Field>
                    )}
                  </form.Field>
                  {!allAccess && environments.isError ? (
                    <p role="alert" className="field-error">
                      Environments could not be loaded. Refresh the page to
                      configure permissions.
                    </p>
                  ) : null}
                  <form.Subscribe selector={(state) => state.errors}>
                    {(errors) =>
                      errors.length ? (
                        <p
                          role="alert"
                          className="text-destructive text-[12px]"
                        >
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
                  disabled={pending}
                  onClick={() => {
                    onClose()
                    issue.reset()
                  }}
                >
                  Cancel
                </Button>
                <form.SubmitButton disabled={pending}>
                  Issue token
                </form.SubmitButton>
              </SheetFooter>
            </form.FormFields>
          </form.AppForm>
        </FormSheetForm>
      )}
    </FormSheet>
  )
}
