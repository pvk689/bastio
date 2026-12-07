import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'

// ---- icons (inline SVG, no external icon font/emoji) -----------------------

export function Icon({ name, size = 18, className = '' }) {
  const common = {
    fill: 'none', stroke: 'currentColor', strokeWidth: 1.7,
    strokeLinecap: 'round', strokeLinejoin: 'round',
  }
  let body = null
  switch (name) {
    case 'shield':
      body = <><path d="M12 3l7 3v5.5c0 4.2-2.8 7.9-7 9.5-4.2-1.6-7-5.3-7-9.5V6l7-3z" /><path d="M9 12l2 2 4-4" /></>
      break
    case 'users':
      body = <><circle cx="9" cy="8" r="3.2" /><path d="M3.5 19v-1.3A3.7 3.7 0 0 1 7.2 14h3.6a3.7 3.7 0 0 1 3.7 3.7V19" /><path d="M16 5.2a3.2 3.2 0 0 1 0 5.6M17.5 14.2a3.6 3.6 0 0 1 3 3.5V19" /></>
      break
    case 'groups':
      body = <><rect x="3" y="4" width="7" height="6" rx="1.2" /><rect x="14" y="4" width="7" height="6" rx="1.2" /><rect x="3" y="14" width="7" height="6" rx="1.2" /><rect x="14" y="14" width="7" height="6" rx="1.2" /></>
      break
    case 'rules':
      body = <><path d="M9 6h11M9 12h11M9 18h11" /><path d="M3.5 6l1.2 1.2L7 5M3.5 12l1.2 1.2L7 11M3.5 18l1.2 1.2L7 17" /></>
      break
    case 'sessions':
      body = <><circle cx="12" cy="12" r="8.2" /><path d="M12 7.5V12l3 2" /></>
      break
    case 'gateways':
      body = <><rect x="3.5" y="4" width="17" height="6" rx="1.5" /><rect x="3.5" y="14" width="17" height="6" rx="1.5" /><path d="M7 7h.01M7 17h.01" /></>
      break
    case 'audit':
      body = <><path d="M6 3.5h12v17l-3-2-3 2-3-2-3 2z" /><path d="M9.5 8.5h5M9.5 12h5" /></>
      break
    case 'search':
      body = <><circle cx="10.8" cy="10.8" r="6.3" /><path d="M15.5 15.5L20 20" /></>
      break
    case 'plus':
      body = <path d="M12 5v14M5 12h14" />
      break
    case 'trash':
      body = <><path d="M4.5 7h15M9.5 7V4.8h5V7M6.5 7l.8 12.2h9.4L17.5 7M10 11v5M14 11v5" /></>
      break
    case 'check':
      body = <path d="M4.5 12.5l5 5 10-11" />
      break
    case 'x':
      body = <path d="M6 6l12 12M18 6L6 18" />
      break
    case 'power':
      body = <><path d="M12 3.5v8" /><path d="M7.3 6.4a7 7 0 1 0 9.4 0" /></>
      break
    case 'refresh':
      body = <><path d="M20 11.5a8 8 0 1 0-2.3 6" /><path d="M20 5.5v6h-6" /></>
      break
    case 'external':
      body = <><path d="M13.5 4.5H19V10M18.8 5.2L11 13" /><path d="M18.5 14v4.5a1 1 0 0 1-1 1H5.5a1 1 0 0 1-1-1V6.5a1 1 0 0 1 1-1H10" /></>
      break
    case 'copy':
      body = <><rect x="8" y="8" width="12" height="12" rx="1.5" /><path d="M16 8V5.5A1.5 1.5 0 0 0 14.5 4h-9A1.5 1.5 0 0 0 4 5.5v9A1.5 1.5 0 0 0 5.5 16H8" /></>
      break
    case 'chevron':
      body = <path d="M9 6l6 6-6 6" />
      break
    case 'menu':
      body = <path d="M4 7h16M4 12h16M4 17h16" />
      break
    case 'logout':
      body = <><path d="M10 4.5H5.5v15H10" /><path d="M14 8l4 4-4 4M9 12h9" /></>
      break
    case 'alert':
      body = <><path d="M12 4l9 15.5H3z" /><path d="M12 10v4M12 17h.01" /></>
      break
    case 'info':
      body = <><circle cx="12" cy="12" r="8.2" /><path d="M12 11v5M12 8h.01" /></>
      break
    case 'clock':
      body = <><circle cx="12" cy="12" r="8.2" /><path d="M12 7.5V12l3 2" /></>
      break
    case 'filter':
      body = <path d="M4 5.5h16l-6 7v5l-4 2v-7z" />
      break
    default:
      body = <circle cx="12" cy="12" r="7" />
  }
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} className={className}
      {...common} aria-hidden="true" focusable="false">{body}</svg>
  )
}

// ---- buttons & badges ------------------------------------------------------

export function Button({ variant = 'secondary', size = 'md', icon, children, className = '', ...props }) {
  return (
    <button type="button" className={`btn btn-${variant} btn-${size} ${className}`} {...props}>
      {icon && <Icon name={icon} size={size === 'sm' ? 15 : 17} />}
      {children}
    </button>
  )
}

export function IconButton({ icon, label, variant = 'ghost', size = 'md', ...props }) {
  return (
    <button type="button" className={`btn btn-${variant} btn-${size} btn-icon`}
      aria-label={label} title={label} {...props}>
      <Icon name={icon} size={size === 'sm' ? 15 : 17} />
    </button>
  )
}

const BADGE_TONES = {
  success: 'ok', active: 'ok', allow: 'ok', online: 'ok', enabled: 'ok',
  danger: 'bad', disabled: 'bad', deny: 'bad', offline: 'bad', revoked: 'bad',
  warning: 'warn', pending: 'warn', local: 'warn',
  info: 'info', idp: 'info', neutral: 'neutral',
}

export function Badge({ tone = 'neutral', children, dot = false, className = '' }) {
  const resolved = BADGE_TONES[tone] || 'neutral'
  return (
    <span className={`badge badge-${resolved} ${className}`}>
      {dot && <span className="badge-dot" aria-hidden="true" />}
      {children}
    </span>
  )
}

export function Spinner({ label = 'Loading' }) {
  return <span className="spinner" role="status" aria-label={label} />
}

export function LoadingBlock({ label = 'Loading…' }) {
  return <div className="loading-block"><Spinner label={label} /><span>{label}</span></div>
}

export function Alert({ tone = 'info', title, children, onDismiss }) {
  return (
    <div className={`alert alert-${tone}`} role={tone === 'error' ? 'alert' : 'status'}>
      <Icon name={tone === 'error' ? 'alert' : 'info'} size={18} />
      <div className="alert-body">
        {title && <strong className="alert-title">{title}</strong>}
        {children && <div className="alert-text">{children}</div>}
      </div>
      {onDismiss && <IconButton icon="x" label="Dismiss" size="sm" onClick={onDismiss} />}
    </div>
  )
}

// ---- toasts ----------------------------------------------------------------

const ToastContext = createContext(() => {})

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([])
  const timers = useRef(new Map())
  const idRef = useRef(0)

  const dismiss = useCallback((id) => {
    setToasts((list) => list.filter((t) => t.id !== id))
    const timer = timers.current.get(id)
    if (timer) clearTimeout(timer)
    timers.current.delete(id)
  }, [])

  const notify = useCallback((toast) => {
    const id = ++idRef.current
    const entry = { id, tone: 'info', ...toast }
    setToasts((list) => [...list.slice(-4), entry])
    timers.current.set(id, setTimeout(() => dismiss(id), entry.tone === 'error' ? 9000 : 4500))
    return id
  }, [dismiss])

  useEffect(() => () => {
    timers.current.forEach((t) => clearTimeout(t))
    timers.current.clear()
  }, [])

  return (
    <ToastContext.Provider value={notify}>
      {children}
      <div className="toast-stack" aria-live="polite" aria-atomic="false">
        {toasts.map((t) => (
          <div key={t.id} className={`toast toast-${t.tone}`}>
            <Icon name={t.tone === 'error' ? 'alert' : t.tone === 'success' ? 'check' : 'info'} size={18} />
            <div className="toast-body">
              {t.title && <strong>{t.title}</strong>}
              {t.message && <span>{t.message}</span>}
            </div>
            <IconButton icon="x" label="Dismiss notification" size="sm" onClick={() => dismiss(t.id)} />
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  )
}

export function useToast() {
  return useContext(ToastContext)
}

// ---- forms -----------------------------------------------------------------

export function Field({ label, hint, children, htmlFor, required = false, className = '' }) {
  return (
    <div className={`field ${className}`}>
      {label && <label className="field-label" htmlFor={htmlFor}>{label}{required && <span className="req"> *</span>}</label>}
      {children}
      {hint && <p className="field-hint">{hint}</p>}
    </div>
  )
}

export function Checkbox({ label, hint, ...props }) {
  return (
    <label className={`checkbox ${props.disabled ? 'is-disabled' : ''}`}>
      <input type="checkbox" {...props} />
      <span className="checkbox-box" aria-hidden="true"><Icon name="check" size={13} /></span>
      <span className="checkbox-text">
        {label}
        {hint && <small>{hint}</small>}
      </span>
    </label>
  )
}

export function SearchInput({ value, onChange, placeholder = 'Search…', label = 'Search' }) {
  return (
    <div className="search-input">
      <Icon name="search" size={16} />
      <input type="search" aria-label={label} placeholder={placeholder} value={value}
        onChange={(e) => onChange(e.target.value)} />
      {value && <IconButton icon="x" label="Clear search" size="sm" onClick={() => onChange('')} />}
    </div>
  )
}

export function PageHeader({ title, description, actions, icon }) {
  return (
    <header className="page-header">
      <div className="page-heading">
        {icon && <span className="page-icon"><Icon name={icon} size={22} /></span>}
        <div>
          <h1>{title}</h1>
          {description && <p>{description}</p>}
        </div>
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  )
}

export function EmptyState({ icon = 'info', title, children, action }) {
  return (
    <div className="empty-state">
      <span className="empty-icon"><Icon name={icon} size={26} /></span>
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action}
    </div>
  )
}

// ---- overlays --------------------------------------------------------------

function useEscape(onClose, open) {
  useEffect(() => {
    if (!open) return undefined
    const handler = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [onClose, open])
}

export function Modal({ open, onClose, title, description, children, footer, size = 'md' }) {
  const panel = useRef(null)
  useEscape(onClose, open)
  useEffect(() => {
    if (open) {
      const prev = document.activeElement
      panel.current?.focus()
      return () => prev?.focus?.()
    }
    return undefined
  }, [open])
  if (!open) return null
  return (
    <div className="overlay" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose() }}>
      <div className={`modal modal-${size}`} role="dialog" aria-modal="true" aria-label={title}
        tabIndex={-1} ref={panel}>
        <div className="modal-head">
          <div>
            <h2>{title}</h2>
            {description && <p>{description}</p>}
          </div>
          <IconButton icon="x" label="Close dialog" onClick={onClose} />
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  )
}

export function Panel({ open, onClose, title, description, children, footer, width = 'wide' }) {
  useEscape(onClose, open)
  if (!open) return null
  return (
    <div className="overlay overlay-right" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose() }}>
      <aside className={`panel panel-${width}`} role="dialog" aria-modal="true" aria-label={title}>
        <div className="panel-head">
          <div>
            <h2>{title}</h2>
            {description && <p>{description}</p>}
          </div>
          <IconButton icon="x" label="Close panel" onClick={onClose} />
        </div>
        <div className="panel-body">{children}</div>
        {footer && <div className="panel-foot">{footer}</div>}
      </aside>
    </div>
  )
}

export function ConfirmDialog({ open, onClose, onConfirm, title, message, confirmLabel = 'Confirm', tone = 'danger', busy = false }) {
  return (
    <Modal open={open} onClose={busy ? () => {} : onClose} title={title} size="sm"
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={busy}>Cancel</Button>
          <Button variant={tone} icon={tone === 'danger' ? 'trash' : 'check'}
            onClick={onConfirm} disabled={busy}>
            {busy ? 'Working…' : confirmLabel}
          </Button>
        </>
      }>
      <p className="confirm-message">{message}</p>
    </Modal>
  )
}

export function TableShell({ children, className = '' }) {
  return <div className={`table-shell ${className}`}><table className="data-table">{children}</table></div>
}

export function KeyValue({ k, v, mono = false }) {
  return (
    <div className="kv">
      <dt>{k}</dt>
      <dd className={mono ? 'mono' : ''}>{v ?? '—'}</dd>
    </div>
  )
}
