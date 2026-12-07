// Small, dependency-free helpers shared by the admin pages.

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

export function parseList(text) {
  if (!text || typeof text !== 'string') return []
  return text
    .split(/[\s,;\n]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

// Accepts the same syntax as policy.ParsePorts: "80,443,8000-8080".
export function parsePorts(text) {
  const out = []
  for (const part of parseList(text)) {
    if (/^\d+$/.test(part)) {
      out.push(Number(part))
      continue
    }
    const range = part.match(/^(\d+)-(\d+)$/)
    if (range) {
      const from = Number(range[1])
      const to = Number(range[2])
      if (to >= from && to - from < 10000) {
        for (let p = from; p <= to; p++) out.push(p)
        continue
      }
    }
    out.push(Number.NaN)
  }
  return out
}

export const joinList = (values, empty = 'Any') => {
  const arr = Array.isArray(values) ? values : []
  return arr.length ? arr.join(', ') : empty
}

export function formatTime(value, { withTime = true } = {}) {
  if (!value) return '—'
  const d = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(d.getTime())) return String(value)
  if (!withTime) return d.toLocaleDateString()
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

export function initials(name) {
  const parts = String(name || '').split(/[\s@._-]+/).filter(Boolean)
  if (!parts.length) return '?'
  return (parts[0][0] + (parts[1]?.[0] || '')).toUpperCase()
}

export function shortID(id, head = 8) {
  const s = String(id || '')
  return s.length > head + 6 ? `${s.slice(0, head)}…${s.slice(-4)}` : s
}

export function errorMessage(err) {
  if (!err) return ''
  if (err.code && err.description) return `[${err.code}] ${err.description}`
  return err.description || err.message || String(err)
}

export function copyText(text) {
  if (navigator.clipboard?.writeText) return navigator.clipboard.writeText(text)
  const el = document.createElement('textarea')
  el.value = text
  el.style.position = 'fixed'
  el.style.opacity = '0'
  document.body.appendChild(el)
  el.select()
  document.execCommand('copy')
  el.remove()
  return Promise.resolve()
}
