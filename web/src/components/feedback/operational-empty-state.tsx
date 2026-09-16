import type { ReactNode } from 'react'

import { StatusMark } from '@/components/feedback/status-mark'

type OperationalEmptyStep = {
  label: string
  detail: string
}

/**
 * Shared empty-state geometry for operational resources such as environments,
 * PowerDNS connections, and zones. The content remains page-owned while the
 * hatch rail, blocked callout, and connected action guide stay consistent.
 */
export function OperationalEmptyState({
  title,
  description,
  blocked,
  steps = [],
  actions,
  surface = 'default',
}: {
  title: ReactNode
  description?: ReactNode
  blocked?: ReactNode
  steps?: readonly OperationalEmptyStep[]
  actions?: ReactNode
  surface?: 'default' | 'canvas'
}) {
  return (
    <section className={surface === 'canvas' ? 'bg-canvas' : 'page-surface'}>
      <div className="border-border grid grid-cols-1 border-b lg:grid-cols-[120px_1fr]">
        <div className="hatch border-border hidden border-r lg:block" />
        <div className="min-w-0 px-5 py-10 md:px-10 md:py-14">
          <h2 className="font-display max-w-[22ch] text-[26px] leading-[1.1] font-semibold tracking-tight md:text-[34px]">
            {title}
          </h2>
          {description ? (
            <div className="text-text-muted mt-4 max-w-[62ch] text-[13px] leading-relaxed">
              {description}
            </div>
          ) : null}
          {blocked ? (
            <div className="border-error bg-surface mt-6 flex max-w-[62ch] items-start gap-3 border-l-2 px-4 py-3">
              <StatusMark label="blocked" tone="error" />
              <div className="text-text-muted text-[12px] leading-relaxed">
                {blocked}
              </div>
            </div>
          ) : null}
          {steps.length > 0 ? (
            <ol className="mt-8 max-w-[62ch]">
              {steps.map((step) => (
                <li
                  key={step.label}
                  className="border-border relative border-l pb-6 pl-6 last:border-transparent last:pb-0"
                >
                  <span
                    aria-hidden="true"
                    className="bg-primary absolute top-1 -left-[3px] size-[5px]"
                  />
                  <div className="text-foreground text-[12px] font-medium tracking-[0.1em] uppercase">
                    {step.label}
                  </div>
                  <p className="text-text-muted mt-2 text-[12px] leading-relaxed [overflow-wrap:anywhere]">
                    {step.detail}
                  </p>
                </li>
              ))}
            </ol>
          ) : null}
          {actions ? (
            <div className="mt-8 flex flex-wrap items-center gap-2">
              {actions}
            </div>
          ) : null}
        </div>
      </div>
    </section>
  )
}
