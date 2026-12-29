import { useEffect, useRef, useState } from 'react'
import { compact, num } from './ui'

function useWidth() {
  const ref = useRef<HTMLDivElement>(null)
  const [w, set] = useState(600)
  useEffect(() => {
    const o = new ResizeObserver(([e]) => set(Math.max(240, e.contentRect.width)))
    if (ref.current) o.observe(ref.current)
    return () => o.disconnect()
  }, [])
  return [ref, w] as const
}

/** Bước chia trục tròn số. */
function ticks(max: number) {
  if (max <= 0) return [0, 1]
  const raw = max / 3
  const p = 10 ** Math.floor(Math.log10(raw))
  const step = Math.max(1, [1, 2, 5, 10].map((m) => m * p).find((s) => s >= raw)!)
  const out = [0]
  while (out[out.length - 1] < max) out.push(out[out.length - 1] + step)
  return out
}

export type Series = { name: string; color: string; values: number[] }

/** Cột theo thời gian (xếp chồng nếu nhiều chuỗi), kèm tooltip và điều khiển bàn phím. */
export function TimeBars({ title, xs, series, bucket }: { title: string; xs: string[]; series: Series[]; bucket: number }) {
  const [ref, w] = useWidth()
  const [hot, setHot] = useState<number | null>(null)
  const H = 200, L = 46, B = 24, T = 8
  const totals = xs.map((_, i) => series.reduce((a, s) => a + s.values[i], 0))
  const ys = ticks(Math.max(...totals, 0))
  const top = ys[ys.length - 1]
  const y = (v: number) => T + (H - T - B) * (1 - v / top)
  const band = (w - L) / xs.length
  const bw = Math.min(24, Math.max(1, band - 2))
  const fmt = (s: string, full = false) => {
    const d = new Date(s)
    const t = d.toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit' })
    const n = d.toLocaleDateString('vi-VN', { day: '2-digit', month: '2-digit' })
    return bucket >= 86400 ? n : full ? `${t} ${n}` : bucket >= 14400 ? n : t
  }
  const every = Math.ceil(xs.length / Math.max(2, Math.floor((w - L) / 72)))
  const move = (d: number) => setHot((h) => Math.min(xs.length - 1, Math.max(0, (h ?? (d > 0 ? -1 : xs.length)) + d)))
  return (
    <div className="chart" ref={ref}>
      {series.length > 1 && <div className="legend">{series.map((s) => <span key={s.name}><i style={{ background: s.color }} />{s.name}</span>)}</div>}
      <svg width={w} height={H} role="img" tabIndex={0} aria-label={`${title}. Dùng phím mũi tên để đọc từng khoảng.`}
        onKeyDown={(e) => { if (e.key === 'ArrowRight') move(1); else if (e.key === 'ArrowLeft') move(-1); else return; e.preventDefault() }}
        onBlur={() => setHot(null)} onPointerLeave={() => setHot(null)}
        onPointerMove={(e) => { const i = Math.floor((e.clientX - e.currentTarget.getBoundingClientRect().left - L) / band); setHot(i >= 0 && i < xs.length ? i : null) }}>
        {ys.map((v) => (
          <g key={v}>
            <line x1={L} x2={w} y1={y(v)} y2={y(v)} className={v === 0 ? 'base' : 'grid'} />
            <text x={L - 8} y={y(v) + 4} textAnchor="end">{compact(v)}</text>
          </g>
        ))}
        {hot !== null && <rect x={L + hot * band} y={T} width={band} height={H - T - B} className="hot" />}
        {xs.map((x, i) => {
          let acc = 0
          return (
            <g key={x} opacity={hot === null || hot === i ? 1 : 0.55}>
              {series.map((s, k) => {
                const v = s.values[i]
                if (!v) return null
                const y0 = y(acc)
                acc += v
                const gap = acc - v > 0 ? 2 : 0
                const h = Math.max(1, y0 - y(acc) - gap)
                const last = !series.slice(k + 1).some((n) => n.values[i])
                const r = last ? Math.min(4, bw / 2, h) : 0
                const X = L + i * band + (band - bw) / 2, Y = y0 - gap - h
                return <path key={s.name} fill={s.color} d={`M${X},${Y + h}V${Y + r}Q${X},${Y} ${X + r},${Y}H${X + bw - r}Q${X + bw},${Y} ${X + bw},${Y + r}V${Y + h}Z`} />
              })}
              {i % every === 0 && L + i * band + band / 2 < w - 16 && <text x={L + i * band + band / 2} y={H - 6} textAnchor="middle">{fmt(x)}</text>}
            </g>
          )
        })}
      </svg>
      {hot !== null && (
        <div className="tip" role="status" style={{ left: Math.min(Math.max(L + hot * band + band / 2, 80), w - 80) }}>
          {series.map((s) => <div key={s.name}><i style={{ background: s.color }} /><b>{num(s.values[hot])}</b> {s.name}</div>)}
          <small>{fmt(xs[hot], true)}</small>
        </div>
      )}
      <details>
        <summary>Xem dạng bảng</summary>
        <div className="scroll short">
          <table>
            <thead><tr><th>Thời điểm</th>{series.map((s) => <th key={s.name} className="num">{s.name}</th>)}</tr></thead>
            <tbody>{xs.map((x, i) => <tr key={x}><td>{fmt(x, true)}</td>{series.map((s) => <td key={s.name} className="num">{num(s.values[i])}</td>)}</tr>)}</tbody>
          </table>
        </div>
      </details>
    </div>
  )
}

/** Xếp hạng dạng thanh ngang; số đứng ngay đầu thanh nên không cần tooltip. */
export function Rank({ rows, empty, onPick }: { rows: { key: string; label: string; note?: string; count: number }[]; empty: string; onPick?: (k: string) => void }) {
  if (!rows.length) return <p className="muted pad">{empty}</p>
  const max = Math.max(...rows.map((r) => r.count))
  return (
    <ol className="rank">
      {rows.map((r) => (
        <li key={r.key}>
          <span className="rank-label">{onPick ? <button type="button" className="link" onClick={() => onPick(r.key)}>{r.label}</button> : r.label}{r.note && <small>{r.note}</small>}</span>
          <span className="rank-bar"><i style={{ width: `${(r.count / max) * 100}%` }} /><b>{num(r.count)}</b></span>
        </li>
      ))}
    </ol>
  )
}
