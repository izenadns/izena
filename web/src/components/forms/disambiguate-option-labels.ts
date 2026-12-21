import type { CheckboxDropdownOption } from './checkbox-dropdown'

/** Number colliding readable labels while retaining each option's identity. */
export function disambiguateOptionLabels(
  options: readonly CheckboxDropdownOption[],
  reservedLabels: readonly string[] = [],
): CheckboxDropdownOption[] {
  const counts = new Map<string, number>()
  const used = new Set(reservedLabels)
  for (const { label } of options) {
    counts.set(label, (counts.get(label) ?? 0) + 1)
    used.add(label)
  }
  const indexes = new Map<string, number>()
  return options.map((option) => {
    if (
      counts.get(option.label) === 1 &&
      !reservedLabels.includes(option.label)
    )
      return option
    let index = indexes.get(option.label) ?? 0
    let label: string
    do {
      label = `${option.label} · ${++index}`
    } while (used.has(label))
    indexes.set(option.label, index)
    used.add(label)
    return { ...option, label }
  })
}

/** Use a stable ID for ambiguous names on actions that target a specific resource. */
export function distinguishById(labels: readonly string[]) {
  // The rendered controls collapse whitespace in names.
  const keyFor = (text: string) =>
    text.trim().replace(/\s+/g, ' ').toLowerCase()
  const counts = new Map<string, number>()
  for (const label of labels) {
    const key = keyFor(label)
    counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  return (label: string, id: string) => {
    if ((counts.get(keyFor(label)) ?? 0) <= 1) return label
    const base = `${label} · ${id}`
    let display = base
    for (let n = 2; counts.has(keyFor(display)); n++) display = `${base} · ${n}`
    return display
  }
}
