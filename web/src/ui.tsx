import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import type { ApiError } from './api'

/* ---------- Thông báo ---------- */
type Toast = { id: number; text: string; bad?: boolean }
let push: (t: Toast) => void = () => {}
let seq = 0
export const toast = (text: string, bad = false) => push({ id: ++seq, text, bad })

export function Toasts() {
  const [list, set] = useState<Toast[]>([])
  useEffect(() => {
    push = (t) => {
      set((l) => [...l, t])
      setTimeout(() => set((l) => l.filter((x) => x.id !== t.id)), t.bad ? 7000 : 3500)
    }
  }, [])
  return (
    <div className="toasts" role="status">
      {list.map((t) => (
        <div key={t.id} className={'toast' + (t.bad ? ' bad' : '')}>{t.text}</div>
      ))}
    </div>
  )
}

/* ---------- Trạng thái ---------- */
export function Loading() {
  return <p className="muted pad" aria-busy="true">Đang tải…</p>
}

export function ErrorNote({ error }: { error: Error | null | undefined }) {
  if (!error) return null
  return <p className="error" role="alert">{error.message}</p>
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action}
    </div>
  )
}

export type Tone = 'good' | 'warn' | 'bad' | 'info' | 'off'
const ICON: Record<Tone, string> = { good: '●', warn: '▲', bad: '■', info: '◆', off: '○' }
export function Badge({ tone = 'off', children }: { tone?: Tone; children: ReactNode }) {
  return (
    <span className={'badge ' + tone}>
      <i aria-hidden>{ICON[tone]}</i>
      {children}
    </span>
  )
}

/* ---------- Khung trang ---------- */
export function Head({ title, sub, children }: { title: ReactNode; sub?: ReactNode; children?: ReactNode }) {
  return (
    <header className="head">
      <div>
        <h1>{title}</h1>
        {sub && <p className="muted">{sub}</p>}
      </div>
      {children && <div className="row">{children}</div>}
    </header>
  )
}

export function Card({ title, sub, actions, children, flush }: { title?: ReactNode; sub?: ReactNode; actions?: ReactNode; children: ReactNode; flush?: boolean }) {
  return (
    <section className={'card' + (flush ? ' flush' : '')}>
      {title && (
        <div className="card-head">
          <div>
            <h2>{title}</h2>
            {sub && <p className="muted">{sub}</p>}
          </div>
          {actions && <div className="row">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  )
}

export type Col<T> = { h: string; c: (r: T) => ReactNode; num?: boolean; act?: boolean }
export function Table<T extends { id: string | number }>({ cols, rows, onRow }: { cols: Col<T>[]; rows: T[]; onRow?: (r: T) => void }) {
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>{cols.map((c) => <th key={c.h} className={c.num ? 'num' : undefined}>{c.act ? <span className="sr">{c.h}</span> : c.h}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id} className={onRow ? 'click' : undefined} onClick={onRow && ((e) => { if (!(e.target as HTMLElement).closest('button,a,input,label')) onRow(r) })}>
              {cols.map((c) => <td key={c.h} data-label={c.act ? undefined : c.h} className={c.num ? 'num' : c.act ? 'act' : undefined}>{c.c(r)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function Pager({ page, per, total, go }: { page: number; per: number; total: number; go: (p: number) => void }) {
  const last = Math.max(1, Math.ceil(total / per))
  if (total <= per && page === 1) return null
  return (
    <nav className="pager" aria-label="Phân trang">
      <span className="muted">{num(total)} mục, trang {page}/{last}</span>
      <Btn small disabled={page <= 1} onClick={() => go(page - 1)}>Trước</Btn>
      <Btn small disabled={page >= last} onClick={() => go(page + 1)}>Sau</Btn>
    </nav>
  )
}

/* ---------- Nút và biểu mẫu ---------- */
type BtnProps = { children: ReactNode; kind?: 'main' | 'danger' | 'quiet'; small?: boolean; busy?: boolean; disabled?: boolean; onClick?: () => void; submit?: boolean; title?: string }
export function Btn({ children, kind, small, busy, disabled, onClick, submit, title }: BtnProps) {
  return (
    <button type={submit ? 'submit' : 'button'} className={['btn', kind, small && 'small'].filter(Boolean).join(' ')} disabled={disabled || busy} aria-busy={busy} onClick={onClick} title={title}>
      {children}
    </button>
  )
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  )
}

export function Text({ label, hint, value, set, ...p }: { label: string; hint?: ReactNode; value: string; set: (v: string) => void } & Omit<React.InputHTMLAttributes<HTMLInputElement>, 'value'>) {
  return <Field label={label} hint={hint}><input {...p} value={value} onChange={(e) => set(e.target.value)} /></Field>
}

export function Num({ label, hint, value, set, ...p }: { label: string; hint?: ReactNode; value: number; set: (v: number) => void } & Omit<React.InputHTMLAttributes<HTMLInputElement>, 'value'>) {
  return <Field label={label} hint={hint}><input {...p} type="number" required value={Number.isNaN(value) ? '' : value} onChange={(e) => set(e.target.valueAsNumber)} /></Field>
}

export function Area({ label, hint, value, set, ...p }: { label: string; hint?: ReactNode; value: string; set: (v: string) => void } & Omit<React.TextareaHTMLAttributes<HTMLTextAreaElement>, 'value'>) {
  return <Field label={label} hint={hint}><textarea rows={4} spellCheck={false} {...p} value={value} onChange={(e) => set(e.target.value)} /></Field>
}

export type Opt = [value: string, label: string]
export function Select({ label, hint, value, set, opts, ...p }: { label: string; hint?: ReactNode; value: string; set: (v: string) => void; opts: Opt[]; required?: boolean; disabled?: boolean }) {
  return (
    <Field label={label} hint={hint}>
      <select {...p} value={value} onChange={(e) => set(e.target.value)}>{opts.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
    </Field>
  )
}

export function Switch({ label, hint, on, set, disabled }: { label: string; hint?: ReactNode; on: boolean; set: (v: boolean) => void; disabled?: boolean }) {
  return (
    <label className={'switch' + (disabled ? ' disabled' : '')}>
      <input type="checkbox" role="switch" checked={on} disabled={disabled} onChange={(e) => set(e.target.checked)} />
      <span>
        {label}
        {hint && <small>{hint}</small>}
      </span>
    </label>
  )
}

export function Checks({ label, opts, value, set, hint }: { label: string; hint?: ReactNode; opts: Opt[]; value: string[]; set: (v: string[]) => void }) {
  return (
    <fieldset>
      <legend>{label}</legend>
      {hint && <small>{hint}</small>}
      <div className="checks">
        {opts.map(([k, l]) => (
          <label key={k}>
            <input type="checkbox" checked={value.includes(k)} onChange={(e) => set(e.target.checked ? [...value, k] : value.filter((x) => x !== k))} />
            {l}
          </label>
        ))}
      </div>
    </fieldset>
  )
}

/* ---------- Hộp thoại ---------- */
export function Dialog({ title, close, children, wide }: { title: string; close: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    ref.current?.showModal()
  }, [])
  return (
    <dialog ref={ref} className={wide ? 'wide' : undefined} aria-labelledby={id} onCancel={(e) => { if (e.target !== ref.current) return; e.preventDefault(); close() }}>
      <header>
        <h2 id={id}>{title}</h2>
        <button type="button" className="x" aria-label="Đóng" onClick={close}>✕</button>
      </header>
      {children}
    </dialog>
  )
}

export function Form({ submit, onSubmit, busy, error, close, children, danger }: { submit: string; onSubmit: () => void; busy?: boolean; error?: ApiError | null; close?: () => void; children: ReactNode; danger?: boolean }) {
  return (
    <form className="form" onSubmit={(e: FormEvent) => { e.preventDefault(); onSubmit() }}>
      {children}
      <ErrorNote error={error} />
      <footer>
        {close && <Btn onClick={close}>Huỷ</Btn>}
        <Btn submit kind={danger ? 'danger' : 'main'} busy={busy}>{submit}</Btn>
      </footer>
    </form>
  )
}

/** Nút xoá có bước xác nhận nêu rõ hậu quả. */
export function Confirm({ label, title, body, action, run, busy, error, small = true }: { label: string; title: string; body: ReactNode; action: string; run: () => Promise<unknown>; busy?: boolean; error?: ApiError | null; small?: boolean }) {
  const [open, set] = useState(false)
  return (
    <>
      <Btn small={small} kind="quiet" onClick={() => set(true)}>{label}</Btn>
      {open && (
        <Dialog title={title} close={() => set(false)}>
          <Form danger submit={action} busy={busy} error={error} close={() => set(false)} onSubmit={() => void run().then(() => set(false), () => {})}>
            <p>{body}</p>
          </Form>
        </Dialog>
      )}
    </>
  )
}

export function Copy({ value, label }: { value: string; label?: string }) {
  const [ok, set] = useState(false)
  return (
    <span className="copy">
      <code aria-label={label}>{value}</code>
      <Btn small kind="quiet" onClick={() => void navigator.clipboard.writeText(value).then(() => { set(true); setTimeout(() => set(false), 1500) }, () => toast('Trình duyệt chặn sao chép, hãy bôi đen và sao chép thủ công', true))}>{ok ? 'Đã chép' : 'Chép'}</Btn>
    </span>
  )
}

/** Hiển thị bí mật đúng một lần. */
export function Secret({ title, note, value, close }: { title: string; note: ReactNode; value: string; close: () => void }) {
  return (
    <Dialog title={title} close={close}>
      <div className="form">
        <p>{note}</p>
        <Copy value={value} />
        <footer><Btn kind="main" onClick={close}>Tôi đã lưu lại</Btn></footer>
      </div>
    </Dialog>
  )
}

/* ---------- Định dạng ---------- */
const nf = new Intl.NumberFormat('vi-VN')
const cf = new Intl.NumberFormat('vi-VN', { notation: 'compact', maximumFractionDigits: 1 })
const df = new Intl.DateTimeFormat('vi-VN', { dateStyle: 'short', timeStyle: 'short' })
const dsf = new Intl.DateTimeFormat('vi-VN', { dateStyle: 'short', timeStyle: 'medium' })
const dd = new Intl.DateTimeFormat('vi-VN', { dateStyle: 'medium' })
const rf = new Intl.RelativeTimeFormat('vi', { numeric: 'auto' })
export const num = (n: number) => nf.format(n)
export const compact = (n: number) => (Math.abs(n) < 10_000 ? nf.format(n) : cf.format(n))
export const time = (s?: string | null) => (s ? df.format(new Date(s)) : 'Chưa có')
export const timeSec = (s: string) => dsf.format(new Date(s))
export const day = (s?: string | null) => (s ? dd.format(new Date(s)) : 'Chưa có')
export function ago(s?: string | null) {
  if (!s) return 'Chưa có'
  const d = (new Date(s).getTime() - Date.now()) / 1000
  const [v, u] = Math.abs(d) < 60 ? [d, 'second'] : Math.abs(d) < 3600 ? [d / 60, 'minute'] : Math.abs(d) < 86400 ? [d / 3600, 'hour'] : [d / 86400, 'day']
  return rf.format(Math.round(v as number), u as Intl.RelativeTimeFormatUnit)
}
export const bytes = (n: number) => {
  const u = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1000 && i < 4) { n /= 1000; i++ }
  return `${nf.format(+n.toFixed(1))} ${u[i]}`
}
const regions = new Intl.DisplayNames('vi', { type: 'region' })
export const country = (c: string) => {
  try { return regions.of(c) ?? c } catch { return c }
}
/** Đổi giá trị ISO sang giá trị của input datetime-local và ngược lại. */
export const toIso = (v: string) => (v ? new Date(v).toISOString() : null)
