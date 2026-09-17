import { useDocumentTitle } from '@/hooks/use-document-title'
import { AuthFrame, AuthPanel, AuthProgress } from './auth-frame'

/**
 * The application bootstrap state uses the same auth chrome as the login
 * surface, matching the canonical application loading screen.
 */
export function AuthLoadingState() {
  useDocumentTitle('Loading')
  return (
    <div aria-busy="true">
      <AuthFrame>
        <AuthPanel title="Starting Izena">
          <AuthProgress label="Starting Izena…" />
        </AuthPanel>
      </AuthFrame>
    </div>
  )
}
