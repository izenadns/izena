export type StatusTone =
  | 'muted'
  | 'success'
  | 'warning'
  | 'error'
  | 'primary'
  | 'violet'

const toneClasses: Record<StatusTone, { text: string; marker: string }> = {
  muted: { text: 'text-text-faint', marker: 'bg-text-faint' },
  success: { text: 'text-success', marker: 'bg-success' },
  warning: { text: 'text-warning', marker: 'bg-warning' },
  error: { text: 'text-error', marker: 'bg-error' },
  primary: { text: 'text-primary-deep', marker: 'bg-primary-deep' },
  violet: { text: 'text-categorical-violet', marker: 'bg-categorical-violet' },
}

export function statusToneTextClass(tone: StatusTone): string {
  return toneClasses[tone].text
}

export function statusToneMarkerClass(tone: StatusTone): string {
  return toneClasses[tone].marker
}
