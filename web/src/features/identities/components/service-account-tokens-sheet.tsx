import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { canChangeToken, TokenStatusMark } from './token-status-mark'
import { formatDate } from '@/lib/format/date'
import { useState } from 'react'

import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { useAppForm } from '@/components/forms/use-app-form'
import { Alert } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { ApiError } from '@/lib/api/errors'
import type { GlobalServiceAccount } from '../api'
import {
  useOneTimeCredential,
  validateTokenName,
} from '../hooks/use-one-time-credential'
import {
  useCreateGlobalServiceAccountToken,
  useDeleteGlobalServiceAccountToken,
  useGlobalServiceAccountTokens,
  useSetGlobalServiceAccountTokenStatus,
} from '../queries'
import { OneTimeCredentialDetails } from './one-time-credential-details'
import { TokenListError } from './token-list-error'

export function ServiceAccountTokensSheet({
  account,
  canManage,
  onClose,
}: {
  account: GlobalServiceAccount
  canManage: boolean
  onClose: () => void
}) {
  const tokens = useGlobalServiceAccountTokens(account.id, canManage)
  const issue = useCreateGlobalServiceAccountToken(account.id)
  const setStatus = useSetGlobalServiceAccountTokenStatus()
  const deleteToken = useDeleteGlobalServiceAccountToken()
  const {
    pending,
    notice,
    protectedWork,
    secret,
    issueCredential,
    acknowledge,
    forgetRevoked,
  } = useOneTimeCredential(issue, setStatus.isPending || deleteToken.isPending)
  const listAvailable = canManage && tokens.isSuccess
  const readOnly = !listAvailable || tokens.fetchStatus !== 'idle'
  const [deleteTarget, setDeleteTarget] = useState<{
    id: string
    name: string
  } | null>(null)
  const secretStatus = tokens.data?.find(
    (token) => token.id === secret?.id,
  )?.status
  const secretDisabled = secretStatus !== undefined && secretStatus !== 'active'
  const close = () => {
    if (protectedWork) return
    issue.reset()
    setStatus.reset()
    deleteToken.reset()
    onClose()
  }
  const form = useAppForm({
    defaultValues: { name: '' },
    onSubmit: async ({ value }) => {
      const name = value.name.trim()
      if (readOnly || account.status !== 'active' || !name) return
      await issueCredential({ serviceAccountId: account.id, data: { name } })
    },
  })

  return (
    <>
      <Sheet
        open
        onOpenChange={(open) => {
          if (!open) close()
        }}
      >
        <SheetContent closeDisabled={protectedWork}>
          <SheetHeader>
            <SheetTitle>Tokens · {account.name}</SheetTitle>
          </SheetHeader>
          <SheetBody>
            <div className="grid gap-5 px-5 py-4">
              {notice && <Alert variant="warn">{notice}</Alert>}
              {pending ? (
                <p role="status" className="secondary-note">
                  Wait for this token operation to finish before leaving.
                </p>
              ) : null}
              {secret ? (
                <OneTimeCredentialDetails credential={secret}>
                  <div className="mt-3">
                    <Button
                      variant="outline"
                      disabled={readOnly || pending || secretDisabled}
                      onClick={() =>
                        setStatus.mutate({
                          serviceAccountId: account.id,
                          tokenId: secret.id,
                          enabled: false,
                        })
                      }
                    >
                      {secretDisabled ? 'Disabled' : 'Disable this token'}
                    </Button>
                  </div>
                </OneTimeCredentialDetails>
              ) : canManage && account.status === 'active' ? (
                <form
                  className="grid gap-3"
                  onSubmit={(event) => {
                    event.preventDefault()
                    void form.handleSubmit()
                  }}
                >
                  <form.AppForm>
                    <form.FormFields disabled={readOnly || pending}>
                      <form.AppField
                        name="name"
                        validators={{ onChange: validateTokenName }}
                      >
                        {(field) => (
                          <field.TextField
                            label="Token name"
                            autoComplete="off"
                          />
                        )}
                      </form.AppField>
                      <form.SubmitButton disabled={readOnly || pending}>
                        Issue token
                      </form.SubmitButton>
                    </form.FormFields>
                  </form.AppForm>
                </form>
              ) : null}
              <MutationErrorAlert
                failed={issue.isError}
                error={issue.error}
                title="Token issuance failed"
                fallback="The result could not be confirmed. Inspect existing tokens before issuing another."
              />
              <section className="token-section-separator">
                <h2 className="label mb-3">Existing tokens</h2>
                {!canManage ? (
                  <p className="secondary-note">
                    The token list is hidden until access is verified.
                  </p>
                ) : tokens.isPending ? (
                  <p className="secondary-note">Loading tokens…</p>
                ) : tokens.isError ? (
                  <TokenListError retry={() => void tokens.refetch()} />
                ) : tokens.data?.length ? (
                  <div className="field-stack">
                    {tokens.data.map((token) => (
                      <div
                        key={token.id}
                        className="flex flex-wrap items-center justify-between gap-3 text-[12px]"
                      >
                        <span className="min-w-0 flex-1 basis-36 [overflow-wrap:anywhere]">
                          <span className="font-semibold">{token.name}</span>
                          <span className="text-text-muted ml-2">
                            {formatDate(token.created_at)}
                          </span>
                        </span>
                        <TokenStatusMark status={token.status} />
                        {account.status !== 'deleting' &&
                          canChangeToken(token.status) && (
                            <Button
                              size="compact"
                              variant="outline"
                              disabled={
                                readOnly ||
                                pending ||
                                (token.status === 'disabled' &&
                                  account.status !== 'active')
                              }
                              onClick={() =>
                                setStatus.mutate({
                                  serviceAccountId: account.id,
                                  tokenId: token.id,
                                  enabled: token.status === 'disabled',
                                })
                              }
                            >
                              {token.status === 'disabled'
                                ? 'Enable'
                                : 'Disable'}
                            </Button>
                          )}
                        <Button
                          size="compact"
                          variant="destructive"
                          disabled={readOnly || pending}
                          onClick={() =>
                            setDeleteTarget({ id: token.id, name: token.name })
                          }
                        >
                          Delete
                        </Button>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="secondary-note">No token issued.</p>
                )}
              </section>
              <MutationErrorAlert
                failed={setStatus.isError}
                error={setStatus.error}
                title="Token update failed"
                fallback="The token could not be updated. Check its status before retrying."
              />
            </div>
          </SheetBody>
          <SheetFooter>
            <Button
              variant="outline"
              disabled={pending}
              onClick={
                secret
                  ? () => {
                      acknowledge()
                      onClose()
                    }
                  : close
              }
            >
              {secret ? 'I stored it' : 'Close'}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
      <ConfirmDialog
        open={listAvailable && deleteTarget !== null}
        confirmDisabled={readOnly}
        onOpenChange={(open) => {
          if (!open && !deleteToken.isPending) {
            deleteToken.reset()
            setDeleteTarget(null)
          }
        }}
        title={`Delete ${deleteTarget?.name ?? 'token'}?`}
        content="This permanently removes the token and its client credentials."
        confirmLabel="Delete token"
        pendingLabel="Deleting…"
        pending={deleteToken.isPending}
        error={
          deleteToken.isError
            ? deleteToken.error instanceof ApiError
              ? deleteToken.error.message
              : 'Deletion could not be confirmed. Check the token status before retrying.'
            : undefined
        }
        onConfirm={async () => {
          if (readOnly || !deleteTarget) return
          await deleteToken.mutateAsync({
            serviceAccountId: account.id,
            tokenId: deleteTarget.id,
          })
          if (forgetRevoked(deleteTarget.id)) form.reset()
          setDeleteTarget(null)
          deleteToken.reset()
        }}
      />
    </>
  )
}
