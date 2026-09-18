import type { ReactNode } from 'react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import type { OneTimeCredential } from '../api'

export function OneTimeCredentialDetails({
  credential: { token, client_id, client_secret, token_endpoint },
  children,
}: {
  credential: OneTimeCredential
  children?: ReactNode
}) {
  return (
    <Alert>
      <AlertTitle>Copy these credentials now</AlertTitle>
      <AlertDescription>
        They will not be shown again.
        <pre className="token-secret-value">
          {JSON.stringify(
            { token, client_id, client_secret, token_endpoint },
            null,
            2,
          )}
        </pre>
        {children}
      </AlertDescription>
    </Alert>
  )
}
