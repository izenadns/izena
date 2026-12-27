import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { useState } from 'react'
import { useAppForm } from '@/components/forms/use-app-form'
import { newGrantDraft, type TokenGrantDraft } from '../personal-token-draft'
import { TokenPermissionFields } from './token-permission-fields'

export function renderPermissionDraft(
  selection: Partial<TokenGrantDraft> = {},
) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  function Editor() {
    const form = useAppForm({ defaultValues: {} })
    const [allAccess, setAllAccess] = useState(true)
    const [grants, setGrants] = useState<TokenGrantDraft[]>(() => [
      {
        ...newGrantDraft(),
        environmentId: 'environment',
        role: 'operator',
        ...selection,
      },
    ])
    return (
      <form.AppForm>
        <TokenPermissionFields
          allAccess={allAccess}
          onAllAccessChange={setAllAccess}
          grants={grants}
          onGrantsChange={setGrants}
          environments={[{ id: 'environment', name: 'Production' }]}
          disabled={false}
        />
      </form.AppForm>
    )
  }

  render(
    <QueryClientProvider client={client}>
      <Editor />
    </QueryClientProvider>,
  )
  const allAccess = screen.getByRole('checkbox', {
    name: 'Use all my current permissions',
  })
  return { client, allAccess }
}
