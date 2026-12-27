import { product } from '@/lib/product'

export function getDocumentTitle(label: string) {
  return `${label} – ${product.name}`
}
