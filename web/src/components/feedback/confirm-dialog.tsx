import { useState, type ReactNode } from 'react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'

type ConfirmDialogProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: ReactNode
  content: ReactNode
  confirmLabel: string
  variant?: 'default' | 'destructive'
  pending?: boolean
  confirmDisabled?: boolean
  pendingLabel?: string
  errorTitle?: string
  error?: ReactNode
  onConfirm: () => void | Promise<void>
}

export function ConfirmDialog(props: ConfirmDialogProps) {
  return props.open ? <OpenConfirmDialog {...props} /> : null
}

function OpenConfirmDialog({
  open,
  onOpenChange,
  title,
  content,
  confirmLabel,
  variant = 'destructive',
  pending = false,
  confirmDisabled = false,
  pendingLabel,
  errorTitle = 'Request failed',
  error,
  onConfirm,
}: ConfirmDialogProps) {
  const [submitting, setSubmitting] = useState(false)
  const [failed, setFailed] = useState(false)
  const working = pending || submitting
  const visibleError =
    error || (failed ? 'The request could not be completed. Try again.' : null)

  const confirm = async () => {
    if (working || confirmDisabled) return
    setSubmitting(true)
    setFailed(false)
    try {
      await onConfirm()
    } catch {
      setFailed(true)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(nextOpen) => {
        if (!working) onOpenChange(nextOpen)
      }}
    >
      <DialogContent size="compact" closeDisabled={working}>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
        </DialogHeader>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">
          <DialogDescription>{content}</DialogDescription>
          {visibleError ? (
            <div className="mt-3">
              <Alert variant="error">
                <AlertTitle>{errorTitle}</AlertTitle>
                <AlertDescription>{visibleError}</AlertDescription>
              </Alert>
            </div>
          ) : null}
        </div>
        <DialogFooter>
          <Button
            variant="secondary"
            disabled={working}
            onClick={() => onOpenChange(false)}
          >
            Cancel
          </Button>
          <Button
            variant={variant}
            disabled={working || confirmDisabled}
            onClick={() => void confirm()}
          >
            {working ? (pendingLabel ?? 'Working…') : confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
