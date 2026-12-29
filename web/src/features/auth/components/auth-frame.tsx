import type { ReactNode } from 'react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { BrandMark, BrandWordmark } from '@/components/ui/brand-mark'

export function AuthFrame({ children }: { children: ReactNode }) {
  return (
    <div className="auth-frame flex min-h-dvh flex-col">
      <header className="bg-chrome text-chrome-text border-chrome-border flex h-11 shrink-0 items-stretch border-b">
        <BrandMark />
        <div className="border-chrome-border flex items-center gap-3 border-r px-4">
          <BrandWordmark />
        </div>
      </header>
      <main className="flex flex-1 items-center justify-center px-4 pt-8 pb-12 min-[480px]:pt-12">
        <div className="w-full max-w-[420px]">{children}</div>
      </main>
    </div>
  )
}

export function AuthPanel({
  title,
  intro,
  children,
}: {
  title: string
  intro?: ReactNode
  children: ReactNode
}) {
  return (
    <div className="auth-panel text-foreground rounded-control border">
      <div className="border-border border-b px-6 py-4">
        <h1 className="font-display text-text text-[24px] leading-none font-semibold tracking-tight">
          {title}
        </h1>
        {intro ? (
          <p className="text-muted-foreground mt-2 text-[12px] leading-relaxed">
            {intro}
          </p>
        ) : null}
      </div>
      {children}
    </div>
  )
}

export function AuthNotice({
  title,
  body,
}: {
  title: string
  body?: ReactNode
}) {
  return (
    <Alert variant="error">
      <AlertTitle>{title}</AlertTitle>
      {body ? <AlertDescription>{body}</AlertDescription> : null}
    </Alert>
  )
}

export function AuthProgress({ label }: { label: string }) {
  return (
    <div className="px-6 py-6" role="status">
      <div className="bg-surface-muted relative h-[3px] w-full overflow-hidden">
        <span className="sweep bg-primary absolute inset-y-0 left-0 w-1/4" />
      </div>
      <p className="mt-3 font-sans text-xs">{label}</p>
    </div>
  )
}
