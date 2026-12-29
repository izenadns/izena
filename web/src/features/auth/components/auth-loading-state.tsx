import { product } from '@/lib/product'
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
        <AuthPanel title={`Starting ${product.name}`}>
          <AuthProgress label={`Starting ${product.name}…`} />
        </AuthPanel>
      </AuthFrame>
    </div>
  )
}
