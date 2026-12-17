import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'

export function DnsChangeNotice() {
  return (
    <Alert variant="warn" role="status">
      <AlertTitle>DNS data changed</AlertTitle>
      <AlertDescription>
        Your draft is still here. Review the current zone before saving.
      </AlertDescription>
    </Alert>
  )
}
