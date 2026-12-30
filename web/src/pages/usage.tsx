import { download, qs, useGet, useSave, type S } from '../api'
import { KIND } from '../labels'
import { useFilter, useMe } from '../me'
import { native } from '../native'
import { Badge, Btn, bytes, Card, Empty, ErrorNote, Head, Loading, num, Table } from '../ui'

type Row = S['UsageRow'] & { id: string }

/** 12 tháng gần nhất theo UTC, khớp với cách máy chủ cộng dồn. */
const months = () => Array.from({ length: 12 }, (_, i) => {
  const d = new Date()
  return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - i, 1)).toISOString().slice(0, 7)
})

export default function Usage() {
  const f = useFilter()
  const me = useMe()
  const list = months()
  const month = f.get('thang') || list[0]
  const q = useGet<S['UsageReport']>('/reports/usage' + qs({ month }), { refetch: 60_000 })
  const csv = useSave(() => download('/reports/usage/export' + qs({ month }), `muc-su-dung-${month}.csv`))
  const rows: Row[] = q.data?.data.map((r) => ({ ...r, id: r.org_id })) ?? []
  const sum = (k: 'requests' | 'blocked' | 'bytes_out') => rows.reduce((n, r) => n + r[k], 0)
  return (
    <>
      <Head title="Mức sử dụng" sub="Lưu lượng cộng dồn theo tháng (giờ UTC). Số liệu vẫn được giữ khi website bị xoá.">{!native && <Btn busy={csv.isPending} onClick={() => csv.mutate()}>Xuất CSV</Btn>}</Head>
      <div className="filters">
        <select aria-label="Tháng" value={month} onChange={(e) => f.put({ thang: e.target.value })}>{list.map((m) => <option key={m} value={m}>Tháng {m.slice(5)}/{m.slice(0, 4)}</option>)}</select>
      </div>
      <ErrorNote error={q.error ?? csv.error} />
      {!q.data ? !q.error && <Loading /> : (
        <div className="stack">
          <div className="tiles">
            {([['Request', num(sum('requests'))], ['Bị chặn', num(sum('blocked'))], ['Đã truyền', bytes(sum('bytes_out'))]] as const).map(([l, v]) => <div className="tile" key={l}><span className="muted">{l}</span><strong>{v}</strong></div>)}
          </div>
          <Card flush>
            {!rows.length ? <Empty title="Chưa có tổ chức nào" /> : (
              <Table<Row> rows={rows} cols={[
                { h: 'Tổ chức', c: (r) => <>{r.org_name}<small>{[KIND[r.org_kind], me.org_kind === 'platform' && r.parent_name].filter(Boolean).join(', ')}</small></> },
                { h: 'Gói', c: (r) => r.plan_name ?? 'Không có' },
                { h: 'Website', num: true, c: (r) => num(r.sites) },
                { h: 'Request', num: true, c: (r) => num(r.requests) },
                { h: 'Bị chặn', num: true, c: (r) => num(r.blocked) },
                { h: 'Đã truyền', num: true, c: (r) => bytes(r.bytes_out) },
                { h: 'Hạn mức', c: (r) => {
                  if (!r.monthly_requests) return 'Không giới hạn'
                  const p = r.requests / r.monthly_requests
                  return <>{num(r.monthly_requests)}<small>{p >= 1 ? <Badge tone="bad">Vượt hạn mức</Badge> : p >= 0.8 ? <Badge tone="warn">Đã dùng {Math.floor(p * 100)}%</Badge> : `Đã dùng ${(p * 100).toLocaleString('vi-VN', { maximumFractionDigits: 1 })}%`}</small></>
                } },
              ]} />
            )}
          </Card>
        </div>
      )}
    </>
  )
}
