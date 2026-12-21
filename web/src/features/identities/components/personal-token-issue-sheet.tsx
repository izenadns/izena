import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import {
  FormSheet,
  FormSheetBody,
  FormSheetForm,
} from '@/components/forms/form-sheet'
import { useAppForm } from '@/components/forms/use-app-form'
import { Alert } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { SheetFooter } from '@/components/ui/sheet'
import type { useEnvironmentCatalog } from '@/features/environments/queries'
import { useStore } from '@tanstack/react-form'
import {
  useOneTimeCredential,
  validateTokenName,
} from '../hooks/use-one-time-credential'
import {
  newGrantDraft,
  personalTokenGrants,
  validateTokenPermissions,
} from '../personal-token-draft'
import {
  useIssuePersonalToken,
  type usePersonalTokens,
  useSetPersonalTokenStatus,
} from '../queries'
import { OneTimeCredentialDetails } from './one-time-credential-details'
import { TokenListError } from './token-list-error'
import { TokenPermissionFields } from './token-permission-fields'

export function PersonalTokenIssueSheet({
  userId,
  tokens,
  environments,
  open,
  onClose,
  mutationPending,
}: {
  userId: string
  tokens: ReturnType<typeof usePersonalTokens>
  environments: ReturnType<typeof useEnvironmentCatalog>
  open: boolean
  onClose: () => void
  mutationPending: boolean
}) {
  const issue = useIssuePersonalToken(userId)
  const setStatus = useSetPersonalTokenStatus(userId)
  const {
    pending,
    notice,
    protectedWork,
    secret,
    issueCredential,
    acknowledge,
  } = useOneTimeCredential(issue, mutationPending || setStatus.isPending)
  const readOnly =
    !tokens.isSuccess || tokens.fetchStatus !== 'idle' || Boolean(notice)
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
      onChange: ({ value }) => validateTokenPermissions(value),
    },
    onSubmit: async ({ value }) => {
      if (readOnly) return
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
        notice ? (
          <Alert variant="warn">{notice}</Alert>
        ) : tokens.isError ? (
          <TokenListError retry={() => void tokens.refetch()} />
        ) : issue.isError ? (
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
            fallback="The operation could not be confirmed. Refresh the token list before retrying."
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
              disabled={readOnly || pending || secretDisabled}
              onClick={() =>
                setStatus.mutate({ tokenId: secret.id, enabled: false })
              }
            >
              {secretDisabled ? 'Disabled' : 'Disable this token'}
            </Button>
          </SheetFooter>
        </>
      ) : notice ? (
        <FormSheetBody>
          <p role="status">Waiting for token issuance…</p>
        </FormSheetBody>
      ) : (
        <FormSheetForm onSubmit={() => form.handleSubmit()}>
          <form.AppForm>
            <form.FormFields disabled={pending}>
              <FormSheetBody>
                <div className="grid gap-4">
                  <form.AppField
                    name="name"
                    validators={{ onChange: validateTokenName }}
                  >
                    {(field) => (
                      <field.TextField
                        label="Token name"
                        autoComplete="off"
                        description="Personal tokens cannot administer the global directory or create other credentials."
                      />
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
                <form.SubmitButton disabled={pending || readOnly}>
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
