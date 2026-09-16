import { createContext } from 'react'

export type ToastMessage = { title: string; description?: string }
export const ToastContext = createContext<
  ((message: ToastMessage) => void) | null
>(null)
