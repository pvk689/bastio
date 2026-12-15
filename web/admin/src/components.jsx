import { forwardRef, useCallback, useRef } from 'react'
import { Button as ArcButton } from './components/arc/button/button'
import { Dialog, DialogClose, DialogContent } from './components/arc/dialog/dialog'
import { SearchField } from './components/arc/search-field/search-field'
import { Skeleton } from './components/arc/skeleton/skeleton'
import { ToastStack, ToastStackProvider, useToastStack } from './components/arc/toast-stack/toast-stack'
import { Tooltip } from './components/arc/tooltip/tooltip'

// Thin app-level wrappers around Arc UI components. Arc owns every control;
// these wrappers only adapt the shared call sites used by the admin pages.

export const Button = forwardRef(function Button(
  { icon, children, variant = 'secondary', size = 'md', type = 'button', className = '', ...props },
  ref,
) {
  return (
    <ArcButton ref={ref} type={type} variant={variant} size={size} className={className} {...props}>
      {icon}
      {children}
    </ArcButton>
  )
})

export const IconButton = forwardRef(function IconButton(
  { icon, label, tooltip, variant = 'ghost', size = 'sm', className = '', ...props },
  ref,
) {
  const classes = ['icon-button', size === 'sm' ? 'icon-button-sm' : '', className].filter(Boolean).join(' ')
  const button = (
    <ArcButton ref={ref} type="button" variant={variant} size={size} className={classes} aria-label={label} {...props}>
      {icon}
    </ArcButton>
  )
  if (!tooltip) return button
  return <Tooltip content={tooltip}>{button}</Tooltip>
})

const TOAST_TONES = { error: 'error', success: 'success', warning: 'warning', info: 'info' }

export function ToastProvider({ children }) {
  return (
    <ToastStackProvider duration={5000}>
      <ToastStack position="bottom-right" />
      {children}
    </ToastStackProvider>
  )
}

export function useToast() {
  const { toast } = useToastStack()
  return useCallback(({ tone = 'info', title, message, description } = {}) => {
    return toast({
      type: TOAST_TONES[tone] || 'info',
      title: title || 'Notification',
      description: message || description || undefined,
    })
  }, [toast])
}

export function SearchInput({ value, onChange, placeholder = 'Search...', label = 'Search' }) {
  return (
    <div className="toolbar-search">
      <SearchField label={label} placeholder={placeholder} value={value} onValueChange={onChange} />
    </div>
  )
}

export function PageHeader({ title, description, actions }) {
  return (
    <header className="page-header">
      <div className="page-heading">
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  )
}

export function LoadingBlock({ label = 'Loading...', lines = 3 }) {
  return (
    <div className="loading-block">
      <Skeleton label={label} lines={lines} />
    </div>
  )
}

export function ConfirmDialog({
  open, onClose, onConfirm, title, message,
  confirmLabel = 'Confirm', tone = 'danger', busy = false,
}) {
  const danger = tone === 'danger'
  return (
    <Dialog open={open} onOpenChange={(next) => { if (!next && !busy) onClose?.() }}>
      <DialogContent title={title || 'Confirm change'} description={message || undefined}>
        <div className="dialog-actions">
          <DialogClose asChild>
            <Button variant="secondary" disabled={busy}>Cancel</Button>
          </DialogClose>
          <Button variant={danger ? 'danger' : 'primary'} loading={busy} onClick={onConfirm}>
            {busy ? 'Working...' : confirmLabel}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}

export function KeyValue({ k, v, mono = false }) {
  return (
    <div className="kv">
      <dt>{k}</dt>
      <dd className={mono ? 'mono' : undefined}>{v ?? '-'}</dd>
    </div>
  )
}

// Keeps the last non-null value so Arc drawers and dialogs can animate out
// with their content still rendered after the selection is cleared.
export function useLast(value) {
  const ref = useRef(value)
  if (value !== null && value !== undefined) ref.current = value
  return ref.current
}
