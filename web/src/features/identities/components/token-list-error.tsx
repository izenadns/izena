import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'

export function TokenListError({ retry }: { retry: () => void }) {
  return (
    <Alert variant="error">
      <AlertTitle>Tokens unavailable</AlertTitle>
      <AlertDescription>
        Refresh the token list before changing credentials.
      </AlertDescription>
      <Button type="button" variant="outline" onClick={retry}>
        Refresh tokens
      </Button>
    </Alert>
  )
}
