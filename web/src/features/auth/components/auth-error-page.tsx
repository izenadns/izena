import type { ReactNode } from 'react'

import { useDocumentTitle } from '@/hooks/use-document-title'
import { Button } from '@/components/ui/button'

import {
  AuthFrame,
  AuthNotice,
  AuthPanel,
} from '@/features/auth/components/auth-frame'

/**
 * Shared full-page failure surface for fatal application boundaries. Callers
 * provide the incident copy so this component stays a reusable presentation
 * surface rather than encoding one failure scenario.
 */
export function AuthErrorPage({
  title,
  noticeTitle,
  description,
  retryLabel,
  onRetry,
}: AuthErrorPageProps) {
  useDocumentTitle('Error')
  return (
    <AuthFrame>
      <AuthPanel title={title}>
        <AuthNotice title={noticeTitle} body={description} />
        <div className="grid gap-2 p-6">
          <Button width="full" type="button" onClick={onRetry}>
            {retryLabel}
          </Button>
        </div>
      </AuthPanel>
    </AuthFrame>
  )
}

export type AuthErrorPageProps = {
  title: string
  noticeTitle: string
  description: ReactNode
  retryLabel: string
  onRetry: () => void
}
