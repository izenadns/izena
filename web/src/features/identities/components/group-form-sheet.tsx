import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { CheckboxDropdown } from '@/components/forms/checkbox-dropdown'
import { disambiguateOptionLabels } from '@/components/forms/disambiguate-option-labels'
import {
  FormSheet,
  FormSheetBody,
  FormSheetForm,
} from '@/components/forms/form-sheet'
import { retainSelectedOptions } from '@/components/forms/retain-selected-options'
import { useAppForm } from '@/components/forms/use-app-form'
import { Button } from '@/components/ui/button'
import { SheetFooter } from '@/components/ui/sheet'
import { invalidateAuthorizationQueries } from '@/features/access/queries'
import { userCatalogQueryOptions } from '@/features/users/queries'
import { useStore } from '@tanstack/react-form'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import type { Group } from '../api'
import {
  useCreateGroup,
  useReplaceGroupMembers,
  useUpdateGroup,
} from '../queries'

export function GroupFormSheet({
  group,
  onClose,
}: {
  group?: Group | undefined
  onClose: () => void
}) {
  const queryClient = useQueryClient()
  const create = useCreateGroup()
  const update = useUpdateGroup()
  const replace = useReplaceGroupMembers()
  const users = useQuery(userCatalogQueryOptions())
  // Creating a group and replacing its members are two public mutations. Keep
  // the created identity in local state so a membership failure can be retried
  // without attempting to create a duplicate group.
  const [savedGroupId, setSavedGroupId] = useState(group?.id)
  const form = useAppForm({
    defaultValues: {
      name: group?.name ?? '',
      description: group?.description ?? '',
      member_ids: group?.member_ids ?? [],
    },
    onSubmit: async ({ value, formApi }) => {
      const name = value.name.trim()
      const description = value.description.trim()
      const body = {
        ...(formApi.getFieldMeta('name')?.isDirty ? { name } : {}),
        ...(formApi.getFieldMeta('description')?.isDirty
          ? { description }
          : {}),
      }
      const membersChanged = formApi.getFieldMeta('member_ids')?.isDirty
      if (savedGroupId && !Object.keys(body).length && !membersChanged) {
        onClose()
        return
      }
      try {
        let groupId = savedGroupId
        if (!groupId) {
          const { id } = await create.mutateAsync({
            data: { name, description },
          })
          groupId = id
          setSavedGroupId(id)
        } else if (Object.keys(body).length > 0) {
          await update.mutateAsync({ groupId, data: body })
        }
        for (const field of ['name', 'description'] as const) {
          formApi.setFieldMeta(field, (meta) => ({ ...meta, isDirty: false }))
        }
        if (membersChanged) {
          await replace.mutateAsync({
            groupId,
            data: { user_ids: value.member_ids },
          })
        }
      } catch {
        // Keep the saved identity and draft available for a membership retry.
        return
      } finally {
        await invalidateAuthorizationQueries(queryClient)
      }
      onClose()
    },
  })
  const error = create.error ?? update.error ?? replace.error
  const memberIDs = useStore(form.store, (state) => state.values.member_ids)
  const pending = useStore(form.store, (state) => state.isSubmitting)
  const memberOptions = retainSelectedOptions(
    (users.data?.items ?? [])
      .filter(
        (user) =>
          user.status === 'active' ||
          group?.member_ids.includes(user.id) ||
          memberIDs.includes(user.id),
      )
      .map((user) => ({
        value: user.id,
        label: [
          user.display_name,
          user.email,
          user.identity_provider === 'local'
            ? 'Local'
            : user.identity_provider.toUpperCase(),
        ].join(' · '),
      })),
    memberIDs,
    (value) => ({ value, label: 'User (name unavailable)' }),
  )
  const options = disambiguateOptionLabels(memberOptions)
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
      title={savedGroupId ? 'Edit group' : 'Create group'}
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
                    !value.trim() ? 'Name is required.' : undefined,
                }}
              >
                {(field) => <field.TextField label="Name" autoComplete="off" />}
              </form.AppField>
              <form.AppField name="description">
                {(field) => (
                  <field.TextField label="Description" autoComplete="off" />
                )}
              </form.AppField>
              <div className="field-stack">
                {users.isPending ? (
                  <p role="status" className="secondary-note">
                    Loading users…
                  </p>
                ) : null}
                {users.isError ? (
                  <p role="alert" className="field-error">
                    Users could not be loaded. Refresh before changing
                    membership.
                  </p>
                ) : null}
                <CheckboxDropdown
                  label="Choose members"
                  options={options}
                  selected={memberIDs}
                  disabled={pending || users.isPending || users.isError}
                  emptyLabel="No users available"
                  onChange={(selected) =>
                    form.setFieldValue('member_ids', selected)
                  }
                />
              </div>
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
                {savedGroupId ? 'Save changes' : 'Create group'}
              </form.SubmitButton>
            </SheetFooter>
          </form.FormFields>
        </form.AppForm>
      </FormSheetForm>
    </FormSheet>
  )
}
