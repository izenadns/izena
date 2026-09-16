import { ToastContext } from './toast-context'
import { useContext } from 'react'
export function useToast() {
  const notify = useContext(ToastContext)
  if (!notify) throw new Error('useToast requires ToastProvider')
  return notify
}
