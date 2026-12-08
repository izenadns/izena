export type MeterTone = 'primary' | 'warning' | 'error' | 'muted'

const fillClasses: Record<MeterTone, string> = {
  primary: 'bg-primary',
  warning: 'bg-warning',
  error: 'bg-error',
  muted: 'bg-border-strong',
}

/**
 * Square-ended 6px operational meter. Null values render a hatched track so
 * unread or incomplete inventory is never presented as zero.
 */
export function MeterBar({
  value,
  max,
  tone = 'primary',
}: {
  value: number | null
  max: number
  tone?: MeterTone
}) {
  if (value === null) {
    return (
      <div
        aria-hidden="true"
        className="hatch border-border bg-surface-muted h-[6px] w-full border"
      />
    )
  }

  const clampedRatio =
    max > 0 && value > 0 ? Math.min(1, Math.max(0, value / max)) : 0
  const widthPercent = clampedRatio * 100

  return (
    <div
      aria-hidden="true"
      className="bg-surface-muted h-[6px] w-full overflow-hidden"
    >
      {value > 0 ? (
        <div
          className={`h-full min-w-[2px] ${fillClasses[tone]}`}
          style={{ width: `${widthPercent}%` }}
        />
      ) : null}
    </div>
  )
}
