import { Link, useNavigate } from 'react-router'
import { qs, useGet, type S } from '../api'
import { Rank, TimeBars } from '../charts'
import { CATEGORY } from '../labels'
import { OrgFilter, SiteFilter, useFilter, useSites, useCan } from '../me'
import { bytes, Card, compact, country, Empty, ErrorNote, Head, Loading, num } from '../ui'

const RANGE: [string, string, string][] = [['1h', '1 giờ qua', 'giờ trước đó'], ['24h', '24 giờ qua', '24 giờ trước đó'], ['7d', '7 ngày qua', '7 ngày trước đó'], ['30d', '30 ngày qua', '30 ngày trước đó']]

function Tile({ label, value, now, was, vs, note }: { label: string; value: string; now?: number; was?: number; vs: string; note?: string }) {
  const d = now !== undefined && was ? (now - was) / was : null
  return (
    <div className="tile">
      <span className="muted">{label}</span>
      <strong>{value}</strong>
      <small>{note ?? (d === null ? 'Chưa đủ dữ liệu để so sánh' : `${d > 0 ? '+' : ''}${(d * 100).toLocaleString('vi-VN', { maximumFractionDigits: Math.abs(d) < 0.1 ? 1 : 0 })}% so với ${vs}`)}</small>
    </div>
  )
}

export default function Overview() {
  const f = useFilter()
  const go = useNavigate()
  const can = useCan()
  const range = RANGE.find((r) => r[0] === f.get('range')) ?? RANGE[1]
  const q = useGet<S['Overview']>('/stats/overview' + qs({ range: range[0], org_id: f.get('org'), site_id: f.get('site') }), { refetch: 30_000 })
  const sites = useSites()
  const d = q.data
  const link = (o: Record<string, string>) => go('/su-kien' + qs({ org: f.get('org'), site: f.get('site'), ...o }))
  return (
    <>
      <Head title="Tổng quan" />
      <div className="filters">
        <select aria-label="Khoảng thời gian" value={range[0]} onChange={(e) => f.put({ range: e.target.value })}>{RANGE.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
        <OrgFilter value={f.get('org')} set={(org) => f.put({ org, site: '' })} />
        <SiteFilter value={f.get('site')} set={(site) => f.put({ site })} org={f.get('org')} />
      </div>
      <ErrorNote error={q.error} />
      {!d ? !q.error && <Loading /> : (
        <div className={'stack' + (q.isPlaceholderData ? ' stale' : '')}>
          {d.totals.requests === 0 && d.previous.requests === 0 && !sites.length && (
            <Card><Empty title="Chưa có website nào được bảo vệ" action={can('sites.write') && <Link to="/website?tao=1">Thêm website đầu tiên</Link>}>Thêm website, xác minh tên miền rồi trỏ DNS về gateway. Số liệu sẽ xuất hiện sau khoảng một phút.</Empty></Card>
          )}
          <div className="tiles">
            <Tile label="Request" value={compact(d.totals.requests)} now={d.totals.requests} was={d.previous.requests} vs={range[2]} />
            <Tile label="Bị chặn" value={compact(d.totals.blocked)} now={d.totals.blocked} was={d.previous.blocked} vs={range[2]} />
            <Tile label="Bị thử thách" value={compact(d.totals.challenged)} now={d.totals.challenged} was={d.previous.challenged} vs={range[2]} />
            <Tile label="Lỗi 5xx" value={compact(d.totals.status_5xx)} now={d.totals.status_5xx} was={d.previous.status_5xx} vs={range[2]} />
            <Tile label="Thời gian phản hồi trung bình" value={`${num(Math.round(d.totals.avg_latency_ms))} ms`} vs="" note={`Đã truyền ${bytes(d.totals.bytes_out)}`} />
          </div>
          <div className="two">
            <Card title="Request theo thời gian">
              <TimeBars title="Request theo thời gian" bucket={d.bucket_secs} xs={d.series.map((p) => p.ts)} series={[{ name: 'Request', color: 'var(--s1)', values: d.series.map((p) => p.requests) }]} />
            </Card>
            <Card title="Bị chặn và bị thử thách">
              <TimeBars title="Bị chặn và bị thử thách theo thời gian" bucket={d.bucket_secs} xs={d.series.map((p) => p.ts)} series={[{ name: 'Bị chặn', color: 'var(--s2)', values: d.series.map((p) => p.blocked) }, { name: 'Bị thử thách', color: 'var(--s1)', values: d.series.map((p) => p.challenged) }]} />
            </Card>
            <Card title="Loại tấn công"><Rank empty="Không có sự kiện trong khoảng này" onPick={(category) => link({ category })} rows={d.categories.map((c) => ({ ...c, label: CATEGORY[c.key] ?? c.key }))} /></Card>
            <Card title="IP gây nhiều sự kiện nhất"><Rank empty="Không có sự kiện trong khoảng này" onPick={(ip) => link({ ip })} rows={d.ips.map((c) => ({ ...c, label: c.key, note: c.label ? country(c.label) : undefined }))} /></Card>
            <Card title="Website có nhiều sự kiện nhất"><Rank empty="Không có sự kiện trong khoảng này" onPick={(site) => link({ site })} rows={d.sites.map((c) => ({ ...c, label: c.label ?? c.key }))} /></Card>
            <Card title="Quốc gia"><Rank empty="Chưa có dữ liệu quốc gia. Gateway cần tệp GeoIP để nhận biết" rows={d.countries.map((c) => ({ ...c, label: country(c.key) }))} /></Card>
          </div>
        </div>
      )}
    </>
  )
}
