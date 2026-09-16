import {
  statusToneMarkerClass,
  statusToneTextClass,
  type StatusTone,
} from './status-tone'

export function StatusIndicator({
  tone = 'muted',
  size = 'default',
  label,
}: {
  tone?: StatusTone
  size?: 'small' | 'default'
  label?: string
}) {
  const markerClass = statusToneMarkerClass(tone)
  const sizeClass = size === 'small' ? 'size-[6px]' : 'size-[8px]'
  return (
    <span
      data-slot="status-indicator"
      className={`status-indicator ${sizeClass} ${markerClass}`}
      aria-label={label}
      role={label ? 'img' : undefined}
      aria-hidden={label ? undefined : true}
    />
  )
}

/** The only boxed status presentation; categories and roles use Badge. */
export function StatusMark({
  label,
  tone = 'muted',
  align = 'start',
  shrink = false,
}: {
  label: string
  tone?: Exclude<StatusTone, 'violet'>
  align?: 'start' | 'end'
  shrink?: boolean
}) {
  return (
    <span
      data-slot="status-mark"
      className={`label-chip border-current ${align === 'end' ? 'justify-end' : ''} ${shrink ? 'shrink-0' : ''} ${statusToneTextClass(tone)}`}
    >
      <StatusIndicator tone={tone} size="small" />
      <span className="truncate">{label}</span>
    </span>
  )
}
