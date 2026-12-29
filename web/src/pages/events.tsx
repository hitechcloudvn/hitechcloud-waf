import { useState } from 'react'
import { api, qs, useGet, useSave, type S } from '../api'
import { ACTION, CATEGORY } from '../labels'
import { OrgFilter, SiteFilter, useCan, useFilter } from '../me'
import { Badge, Btn, Card, country, Dialog, Empty, ErrorNote, Head, Loading, Table, timeSec } from '../ui'
import { RuleForm } from './protect'

type Ev = S['Event']

function Detail({ e, close }: { e: Ev; close: () => void }) {
  const can = useCan()
  const [rule, setRule] = useState(false)
  const ban = useSave(() => api('POST', '/ip-entries', { site_id: e.site_id, kind: 'deny', nets: [e.client_ip], note: `Từ sự kiện ${e.id}` }), `Đã chặn ${e.client_ip} trên ${e.site_name}`, close)
  if (rule) {
    const path = e.uri.split('?')[0]
    return <RuleForm close={close} draft={{ site_id: e.site_id, org_id: e.org_id, name: `Ngoại lệ ${path}`.slice(0, 120), action: 'allow', conditions: [{ field: 'path', op: 'equals', values: [path] }] }}
      note="Request khớp quy tắc cho phép sẽ bỏ qua toàn bộ kiểm tra tấn công. Hãy thêm điều kiện thật hẹp, ví dụ kèm IP hoặc phương thức." />
  }
  const [label, tone] = ACTION[e.action] ?? [e.action, 'off']
  return (
    <Dialog wide title={CATEGORY[e.category] ?? e.category} close={close}>
      <div className="form">
        <dl className="kv">
          <dt>Xử lý</dt><dd><Badge tone={tone}>{label}</Badge></dd>
          <dt>Thời điểm</dt><dd>{timeSec(e.ts)}</dd>
          <dt>Website</dt><dd>{e.site_name}</dd>
          <dt>IP nguồn</dt><dd><code>{e.client_ip}</code> {e.country && country(e.country)}</dd>
          <dt>Request</dt><dd><code>{e.method} {e.host}{e.uri}</code></dd>
          <dt>User-Agent</dt><dd>{e.user_agent || 'Không gửi'}</dd>
          <dt>Quy tắc</dt><dd><code>{e.rule_id}</code></dd>
          {e.location && <><dt>Vị trí</dt><dd><code>{e.location}</code></dd></>}
          {e.evidence && <><dt>Đoạn khớp</dt><dd><code>{e.evidence}</code></dd></>}
          {e.confidence > 0 && <><dt>Độ tin cậy</dt><dd>{e.confidence}/100</dd></>}
          <dt>Mã sự kiện</dt><dd><code>{e.id}</code></dd>
        </dl>
        <ErrorNote error={ban.error} />
        {can('rules.write') && (
          <footer>
            <Btn onClick={() => setRule(true)}>Báo nhầm, tạo ngoại lệ</Btn>
            <Btn kind="danger" busy={ban.isPending} onClick={() => ban.mutate()}>Chặn IP này</Btn>
          </footer>
        )}
      </div>
    </Dialog>
  )
}

export default function Events() {
  const f = useFilter()
  const [cursors, setCursors] = useState<string[]>([])
  const [open, setOpen] = useState<Ev | null>(null)
  const put = (o: Record<string, string>) => { setCursors([]); f.put(o) }
  const q = useGet<S['EventPage']>('/events' + qs({ org_id: f.get('org'), site_id: f.get('site'), action: f.get('action'), category: f.get('category'), ip: f.get('ip'), q: f.get('q'), cursor: cursors.at(-1), limit: 50 }), { refetch: cursors.length ? undefined : 15_000 })
  const [ip, setIp] = useState(f.get('ip'))
  const [text, setText] = useState(f.get('q'))
  return (
    <>
      <Head title="Sự kiện" sub="Request bị chặn, bị thử thách hoặc được ghi nhận. Bấm vào một dòng để xem chi tiết." />
      <form className="filters" onSubmit={(e) => { e.preventDefault(); put({ ip: ip.trim(), q: text.trim() }) }}>
        <OrgFilter value={f.get('org')} set={(org) => put({ org, site: '' })} />
        <SiteFilter value={f.get('site')} set={(site) => put({ site })} org={f.get('org')} />
        <select aria-label="Xử lý" value={f.get('action')} onChange={(e) => put({ action: e.target.value })}><option value="">Mọi xử lý</option>{Object.entries(ACTION).map(([k, [l]]) => <option key={k} value={k}>{l}</option>)}</select>
        <select aria-label="Loại" value={f.get('category')} onChange={(e) => put({ category: e.target.value })}><option value="">Mọi loại</option>{Object.entries(CATEGORY).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
        <input aria-label="IP hoặc dải CIDR" placeholder="IP hoặc dải CIDR" value={ip} onChange={(e) => setIp(e.target.value)} />
        <input aria-label="Đường dẫn hoặc mã sự kiện" placeholder="Đường dẫn hoặc mã sự kiện" value={text} onChange={(e) => setText(e.target.value)} />
        <Btn submit>Lọc</Btn>
      </form>
      <ErrorNote error={q.error} />
      {!q.data ? !q.error && <Loading /> : (
        <Card flush>
          {!q.data.data.length ? <Empty title="Không có sự kiện nào khớp bộ lọc">Thử nới khoảng lọc. Nếu website vừa được thêm, hãy kiểm tra tên miền đã xác minh và trỏ DNS về gateway.</Empty> : (
            <Table<Ev> onRow={setOpen} rows={q.data.data} cols={[
              { h: 'Thời điểm', c: (e) => <button type="button" className="link nowrap" onClick={() => setOpen(e)}>{timeSec(e.ts)}</button> },
              { h: 'Xử lý', c: (e) => { const [l, t] = ACTION[e.action] ?? [e.action, 'off']; return <Badge tone={t}>{l}</Badge> } },
              { h: 'Loại', c: (e) => CATEGORY[e.category] ?? e.category },
              { h: 'IP nguồn', c: (e) => <><code>{e.client_ip}</code>{e.country && <small>{country(e.country)}</small>}</> },
              { h: 'Request', c: (e) => <><code className="uri" title={e.uri}>{e.method} {e.uri}</code><small>{e.host}</small></> },
            ]} />
          )}
        </Card>
      )}
      {(cursors.length > 0 || q.data?.next_cursor) && (
        <nav className="pager" aria-label="Phân trang">
          <Btn small disabled={!cursors.length} onClick={() => setCursors([])}>Mới nhất</Btn>
          <Btn small disabled={!cursors.length} onClick={() => setCursors(cursors.slice(0, -1))}>Trước</Btn>
          <Btn small disabled={!q.data?.next_cursor || q.isPlaceholderData} onClick={() => setCursors([...cursors, q.data!.next_cursor!])}>Cũ hơn</Btn>
        </nav>
      )}
      {open && <Detail e={open} close={() => setOpen(null)} />}
    </>
  )
}
