// Small, dependency-free helpers shared by the admin pages.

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
  if (!value) return '-'
  const d = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(d.getTime())) return String(value)
  if (!withTime) return d.toLocaleDateString()
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

// Compact date + time for dense tables; the year is included when it differs
// from the current year. title/full helpers still carry the exact timestamp.
export function formatCompactTime(value) {
  if (!value) return '-'
  const d = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(d.getTime())) return String(value)
  try {
    const options = { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }
    if (d.getFullYear() !== new Date().getFullYear()) options.year = 'numeric'
    return d.toLocaleString(undefined, options)
  } catch {
    return formatTime(value)
  }
}

// Full timestamp with seconds and timezone, used for precise audit/session facts.
export function formatFullTime(value) {
  if (!value) return '-'
  const d = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(d.getTime())) return String(value)
  try {
    return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'long' })
  } catch {
    return d.toLocaleString()
  }
}

// Relative distance to a timestamp, e.g. "in 7 hours" or "5 minutes ago".
export function formatRelative(value, now = Date.now()) {
  if (!value) return ''
  const t = (value instanceof Date ? value : new Date(value)).getTime()
  if (Number.isNaN(t)) return ''
  const diff = t - now
  const abs = Math.abs(diff)
  try {
    const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' })
    if (abs < 45 * 1000) return rtf.format(0, 'second')
    if (abs < 45 * 60 * 1000) return rtf.format(Math.round(diff / 60000), 'minute')
    if (abs < 22 * 3600 * 1000) return rtf.format(Math.round(diff / 3600000), 'hour')
    if (abs < 26 * 86400 * 1000) return rtf.format(Math.round(diff / 86400000), 'day')
    return rtf.format(Math.round(diff / (30 * 86400000)), 'month')
  } catch {
    return ''
  }
}

// Peer addresses are stored as inet values such as 10.42.0.2/32; show the
// address without its host prefix in compact admin views.
export function formatIP(value) {
  const raw = String(value || '').trim()
  if (!raw) return '-'
  return raw.replace(/\/(32|128)$/, '')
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

// Admin mutation responses may include reconcile warnings (for example when
// the policy was saved but a firewall update failed). Show them instead of
// silently reporting success.
export function notifyWarnings(notify, res, title = 'Policy saved with warnings') {
  if (!res || typeof res !== 'object' || !Array.isArray(res.warnings)) return []
  const warnings = res.warnings
    .map((warning) => String(warning).trim())
    .filter(Boolean)
  if (warnings.length) {
    notify({ tone: 'warning', title, message: warnings.join(' ') })
  }
  return warnings
}
