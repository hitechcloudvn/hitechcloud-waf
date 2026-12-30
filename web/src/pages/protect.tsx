import { useState, type ReactNode } from 'react'
import { api, qs, useGet, useSave, type Page, type S } from '../api'
import { CATEGORY, FIELD, KIND, look, OP, RULE_ACTION } from '../labels'
import { OrgFilter, OrgPick, SiteFilter, useCan, useFilter, useMe, useSites } from '../me'
import { Area, Badge, Btn, Card, Confirm, day, Dialog, Empty, ErrorNote, Field, Form, Head, Loading, Num, Pager, Select, Switch, Table, Text, time, toast, toIso } from '../ui'
import { IpDialog } from './events'

type Rule = S['Rule']
type Cond = S['Condition']
type Draft = { id?: string; org_id: string; site_id?: string | null; name: string; action: string; conditions: Cond[]; enabled?: boolean; priority?: number; expires_at?: string | null }
const MULTI = ['in', 'not_in', 'equals', 'not_equals', 'contains', 'not_contains', 'starts_with', 'ends_with', 'regex']

export function RuleForm({ draft, close, note }: { draft?: Draft; close: () => void; note?: ReactNode }) {
  const me = useMe()
  const [v, set] = useState<Draft>(draft ?? { org_id: me.org_id, site_id: null, name: '', action: 'block', conditions: [{ field: 'path', op: 'starts_with', values: [] }] })
  const [exp, setExp] = useState('')
  const put = (o: Partial<Draft>) => set({ ...v, ...o })
  const cond = (i: number, o: Partial<Cond>) => put({ conditions: v.conditions.map((c, k) => (k === i ? { ...c, ...o } : c)) })
  const sites = useSites(v.org_id === me.org_id && me.org_kind !== 'client' ? '' : v.org_id)
  const save = useSave(() => {
    const conditions = v.conditions.map((c) => ({ ...c, name: ['header', 'cookie'].includes(c.field) ? c.name : null, values: MULTI.includes(c.op) ? (c.values ?? []).map((x) => x.trim()).filter(Boolean) : [] }))
    const common = { name: v.name, action: v.action, conditions, enabled: v.enabled ?? true, priority: v.priority ?? 100, expires_at: toIso(exp) }
    return v.id ? api('PATCH', '/rules/' + v.id, common) : api('POST', '/rules', { ...common, org_id: v.site_id ? null : v.org_id, site_id: v.site_id })
  }, 'Đã lưu quy tắc', close)
  return (
    <Dialog wide title={v.id ? 'Sửa quy tắc' : 'Tạo quy tắc'} close={close}>
      <Form submit="Lưu quy tắc" busy={save.isPending} error={save.error} close={close} onSubmit={() => save.mutate()}>
        {note && <p className="note">{note}</p>}
        <Text label="Tên" required value={v.name} set={(name) => put({ name })} placeholder="Chặn truy cập trang quản trị từ bên ngoài" />
        {!v.id && <div className="cols">
          <OrgPick value={v.org_id} set={(org_id) => put({ org_id, site_id: null })} label="Thuộc tổ chức" />
          <Select label="Áp dụng cho" value={v.site_id ?? ''} set={(s) => put({ site_id: s || null })} opts={[['', 'Mọi website của tổ chức và cấp dưới'], ...sites.map((s) => [s.id, s.name] as [string, string])]} />
        </div>}
        <fieldset className="form">
          <legend>Khi request thoả mọi điều kiện</legend>
          {v.conditions.map((c, i) => (
            <div className="cond" key={i}>
              <select aria-label="Thuộc tính" value={c.field} onChange={(e) => cond(i, { field: e.target.value as Cond['field'] })}>{FIELD.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
              <select aria-label="So sánh" value={c.op} onChange={(e) => cond(i, { op: e.target.value as Cond['op'] })}>{OP.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
              {MULTI.includes(c.op) ? <textarea aria-label="Giá trị, mỗi dòng một giá trị" rows={Math.max(1, Math.min(6, (c.values ?? []).length))} required placeholder="Mỗi dòng một giá trị" value={(c.values ?? []).join('\n')} onChange={(e) => cond(i, { values: e.target.value.split('\n') })} /> : <span />}
              {v.conditions.length > 1 ? <Btn small kind="quiet" onClick={() => put({ conditions: v.conditions.filter((_, k) => k !== i) })}>Bỏ</Btn> : <span />}
              {['header', 'cookie'].includes(c.field) && <input className="name" aria-label="Tên header hoặc cookie" required placeholder={c.field === 'header' ? 'Tên header, ví dụ Referer' : 'Tên cookie'} value={c.name ?? ''} onChange={(e) => cond(i, { name: e.target.value })} />}
            </div>
          ))}
          <div><Btn small onClick={() => put({ conditions: [...v.conditions, { field: 'path', op: 'starts_with', values: [] }] })}>Thêm điều kiện</Btn></div>
        </fieldset>
        <div className="cols">
          <Select label="Thì" value={v.action} set={(action) => put({ action })} opts={[['block', 'Chặn'], ['challenge', 'Thử thách trình duyệt'], ['allow', 'Cho phép, bỏ qua kiểm tra'], ['log', 'Chỉ ghi nhận']]} />
          <Num label="Thứ tự" hint="Số nhỏ chạy trước" min={1} max={100000} value={v.priority ?? 100} set={(priority) => put({ priority })} />
          <Text label="Hết hạn" hint={v.expires_at ? `Hiện tại: ${time(v.expires_at)}. Bỏ trống để giữ nguyên` : 'Bỏ trống nếu không hết hạn'} type="datetime-local" value={exp} set={setExp} />
        </div>
        <Switch label="Đang bật" on={v.enabled ?? true} set={(enabled) => put({ enabled })} />
      </Form>
    </Dialog>
  )
}

const summary = (c: Cond) => `${look(FIELD, c.field)}${c.name ? ` ${c.name}` : ''} ${look(OP, c.op)} ${(c.values ?? []).slice(0, 2).join(', ')}${(c.values ?? []).length > 2 ? ` và ${c.values!.length - 2} giá trị khác` : ''}`

function Templates({ site0, close }: { site0: string; close: () => void }) {
  const q = useGet<S['TemplateOut'][]>('/rule-templates')
  const [site, setSite] = useState(site0)
  const add = useSave((k: string) => api<S['Applied']>('POST', `/sites/${site}/templates/${k}`), undefined, (r) => toast(r.rules + r.rate_limits ? `Đã thêm ${r.rules} quy tắc và ${r.rate_limits} giới hạn tần suất` : 'Website đã có sẵn bộ quy tắc này'))
  return (
    <Dialog wide title="Thêm bộ quy tắc có sẵn" close={close}>
      <div className="form">
        <Field label="Áp dụng cho website"><SiteFilter value={site} set={setSite} any="Chọn website" /></Field>
        <ErrorNote error={q.error ?? add.error} />
        {q.data?.map((t) => (
          <Card key={t.key} title={t.name} sub={t.about} actions={<Btn small disabled={!site} busy={add.isPending && add.variables === t.key} onClick={() => add.mutate(t.key)}>Thêm</Btn>}>
            <small className="muted">{[...t.rules, ...t.rate_limits].join('; ')}</small>
          </Card>
        ))}
      </div>
    </Dialog>
  )
}

export function Rules() {
  const f = useFilter()
  const can = useCan()
  const me = useMe()
  const [edit, setEdit] = useState<Rule | 'new' | null>(null)
  const [tpl, setTpl] = useState(false)
  const q = useGet<Page<Rule>>('/rules' + qs({ org_id: f.get('org'), site_id: f.get('site'), page: f.page }))
  const toggle = useSave((r: Rule) => api('PATCH', '/rules/' + r.id, { enabled: !r.enabled }))
  const del = useSave((id: string) => api('DELETE', '/rules/' + id), 'Đã xoá quy tắc')
  const w = can('rules.write')
  return (
    <>
      <Head title="Quy tắc" sub="Quy tắc của nền tảng chạy trước, rồi đến đại lý, rồi đến khách hàng. Quy tắc cho phép hoặc chặn đầu tiên khớp sẽ quyết định.">
        {w && <Btn onClick={() => setTpl(true)}>Bộ quy tắc có sẵn</Btn>}{w && <Btn kind="main" onClick={() => setEdit('new')}>Tạo quy tắc</Btn>}
      </Head>
      <div className="filters"><OrgFilter value={f.get('org')} set={(org) => f.put({ org, site: '' })} /><SiteFilter value={f.get('site')} set={(site) => f.put({ site })} org={f.get('org')} /></div>
      <ErrorNote error={q.error ?? toggle.error} />
      {!q.data ? !q.error && <Loading /> : (
        <Card flush>
          {!q.data.data.length ? <Empty title="Chưa có quy tắc riêng">Bộ phát hiện tấn công vẫn hoạt động. Tạo quy tắc khi cần chặn hoặc cho phép theo điều kiện của riêng bạn.</Empty> : (
            <Table<Rule> rows={q.data.data} cols={[
              { h: 'Quy tắc', c: (r) => <>{r.name}{r.conditions.map((c, i) => <small key={i}>{summary(c)}</small>)}</> },
              { h: 'Xử lý', c: (r) => { const [l, t] = RULE_ACTION[r.action]; return <Badge tone={t}>{l}</Badge> } },
              { h: 'Áp dụng', c: (r) => <>{r.site_name ?? 'Mọi website'}{me.org_kind !== 'client' && <small>{r.org_name} ({KIND[r.org_kind].toLowerCase()})</small>}</> },
              { h: 'Thứ tự', num: true, c: (r) => r.priority },
              { h: 'Trạng thái', c: (r) => <>{r.expires_at && new Date(r.expires_at) < new Date() ? <Badge>Đã hết hạn</Badge> : r.enabled ? <Badge tone="good">Bật</Badge> : <Badge>Tắt</Badge>}{r.expires_at && <small>Hết hạn {time(r.expires_at)}</small>}</> },
              ...(w ? [{ h: 'Thao tác', act: true, c: (r: Rule) => <>
                <Btn small kind="quiet" disabled={toggle.isPending} onClick={() => toggle.mutate(r)}>{r.enabled ? 'Tắt' : 'Bật'}</Btn>
                <Btn small kind="quiet" onClick={() => setEdit(r)}>Sửa</Btn>
                <Confirm label="Xoá" title={`Xoá quy tắc ${r.name}?`} body="Quy tắc ngừng có hiệu lực ngay." action="Xoá quy tắc" run={() => del.mutateAsync(r.id)} busy={del.isPending} error={del.error} />
              </> }] : []),
            ]} />
          )}
        </Card>
      )}
      {q.data && <Pager page={q.data.page} per={q.data.per_page} total={q.data.total} go={(p) => f.put({ page: String(p) })} />}
      {tpl && <Templates site0={f.get('site')} close={() => setTpl(false)} />}
      {edit && <RuleForm draft={edit === 'new' ? undefined : edit} close={() => setEdit(null)} />}
    </>
  )
}

/* ---------- Danh sách IP ---------- */
function IpForm({ close }: { close: () => void }) {
  const me = useMe()
  const [org, setOrg] = useState(me.org_id)
  const [site, setSite] = useState('')
  const [kind, setKind] = useState('deny')
  const [nets, setNets] = useState('')
  const [note, setNote] = useState('')
  const [exp, setExp] = useState('')
  const sites = useSites(org === me.org_id && me.org_kind !== 'client' ? '' : org)
  const save = useSave(() => api('POST', '/ip-entries', { org_id: site ? null : org, site_id: site || null, kind, nets: nets.split(/[\s,;]+/).filter(Boolean), note, expires_at: toIso(exp) }), 'Đã lưu danh sách IP', close)
  return (
    <Dialog title="Thêm IP" close={close}>
      <Form submit="Lưu danh sách" busy={save.isPending} error={save.error} close={close} onSubmit={() => save.mutate()}>
        <Select label="Xử lý" value={kind} set={setKind} opts={[['deny', 'Chặn'], ['allow', 'Cho phép, bỏ qua mọi kiểm tra']]} />
        <Area label="IP hoặc dải CIDR" hint="Mỗi dòng một mục, tối đa 1.000 mục mỗi lần" required rows={6} value={nets} set={setNets} placeholder={'203.0.113.7\n198.51.100.0/24'} />
        <div className="cols">
          <OrgPick value={org} set={(o) => { setOrg(o); setSite('') }} label="Thuộc tổ chức" />
          <Select label="Áp dụng cho" value={site} set={setSite} opts={[['', 'Mọi website của tổ chức'], ...sites.map((s) => [s.id, s.name] as [string, string])]} />
        </div>
        <Text label="Ghi chú" maxLength={300} value={note} set={setNote} />
        <Text label="Hết hạn" hint="Bỏ trống nếu không hết hạn" type="datetime-local" value={exp} set={setExp} />
      </Form>
    </Dialog>
  )
}

export function Ips() {
  const f = useFilter()
  const can = useCan()
  const me = useMe()
  const [text, setText] = useState(f.get('q'))
  const [add, setAdd] = useState(false)
  const [ip, setIp] = useState('')
  const q = useGet<Page<S['IpEntry']>>('/ip-entries' + qs({ org_id: f.get('org'), site_id: f.get('site'), q: f.get('q'), page: f.page }))
  const del = useSave((id: string) => api('DELETE', '/ip-entries/' + id), 'Đã xoá')
  const w = can('rules.write')
  return (
    <>
      <Head title="Danh sách IP" sub="Áp dụng trước mọi kiểm tra khác. Khi một IP nằm trong cả hai danh sách cùng cấp, danh sách cho phép được ưu tiên.">{w && <Btn kind="main" onClick={() => setAdd(true)}>Thêm IP</Btn>}</Head>
      <form className="filters" onSubmit={(e) => { e.preventDefault(); f.put({ q: text.trim() }) }}>
        <OrgFilter value={f.get('org')} set={(org) => f.put({ org, site: '' })} />
        <SiteFilter value={f.get('site')} set={(site) => f.put({ site })} org={f.get('org')} />
        <input aria-label="IP hoặc ghi chú" placeholder="IP hoặc ghi chú" value={text} onChange={(e) => setText(e.target.value)} />
        <Btn submit>Tìm</Btn>
      </form>
      <ErrorNote error={q.error} />
      {!q.data ? !q.error && <Loading /> : (
        <Card flush>
          {!q.data.data.length ? <Empty title="Không có IP nào">Thêm IP văn phòng vào danh sách cho phép, hoặc chặn các IP phá hoại.</Empty> : (
            <Table<S['IpEntry']> rows={q.data.data} cols={[
              { h: 'IP', c: (i) => { const v = i.net.replace(/\/(32|128)$/, ''); return v.includes('/') || !can('events.read') ? <code>{v}</code> : <button type="button" className="link" onClick={() => setIp(v)}><code>{v}</code></button> } },
              { h: 'Xử lý', c: (i) => (i.kind === 'allow' ? <Badge tone="good">Cho phép</Badge> : <Badge tone="bad">Chặn</Badge>) },
              { h: 'Áp dụng', c: (i) => <>{i.site_name ?? 'Mọi website'}{me.org_kind !== 'client' && <small>{i.org_name}</small>}</> },
              { h: 'Ghi chú', c: (i) => i.note },
              { h: 'Hết hạn', c: (i) => (i.expires_at ? time(i.expires_at) : 'Không') },
              ...(w ? [{ h: 'Thao tác', act: true, c: (i: S['IpEntry']) => <Btn small kind="quiet" disabled={del.isPending} onClick={() => del.mutate(i.id)}>Xoá</Btn> }] : []),
            ]} />
          )}
        </Card>
      )}
      {q.data && <Pager page={q.data.page} per={q.data.per_page} total={q.data.total} go={(p) => f.put({ page: String(p) })} />}
      {ip && <IpDialog ip={ip} close={() => setIp('')} />}
      {add && <IpForm close={() => setAdd(false)} />}
    </>
  )
}

/* ---------- Chứng chỉ ---------- */
function CertForm({ mode, close }: { mode: 'acme' | 'upload'; close: () => void }) {
  const me = useMe()
  const [org, setOrg] = useState(me.org_id)
  const [cert, setCert] = useState('')
  const [key, setKey] = useState('')
  const [picked, setPicked] = useState<string[]>([])
  const domains = useSites(org).filter((s) => s.org_id === org).flatMap((s) => s.domains).filter((d) => d.verified_at && !d.domain.startsWith('*')).map((d) => d.domain)
  const save = useSave(() => (mode === 'acme' ? api('POST', '/certificates/acme', { org_id: org, domains: picked }) : api('POST', '/certificates', { org_id: org, cert_pem: cert, key_pem: key })), mode === 'acme' ? 'Đã gửi yêu cầu, thường mất khoảng một phút' : 'Đã tải lên chứng chỉ', close)
  return (
    <Dialog title={mode === 'acme' ? 'Cấp chứng chỉ tự động' : 'Tải lên chứng chỉ'} close={close}>
      <Form submit={mode === 'acme' ? 'Yêu cầu chứng chỉ' : 'Tải lên'} busy={save.isPending} error={save.error} close={close} onSubmit={() => save.mutate()}>
        <OrgPick value={org} set={(o) => { setOrg(o); setPicked([]) }} label="Thuộc tổ chức" />
        {mode === 'acme' ? (
          domains.length ? (
            <fieldset>
              <legend>Tên miền</legend>
              <small>Tên miền cần đã trỏ DNS về gateway. Chứng chỉ tự gia hạn trước khi hết hạn 30 ngày. Tên miền dạng *.example.vn cần tải chứng chỉ lên.</small>
              <div className="checks">{domains.map((d) => <label key={d}><input type="checkbox" checked={picked.includes(d)} onChange={(e) => setPicked(e.target.checked ? [...picked, d] : picked.filter((x) => x !== d))} />{d}</label>)}</div>
            </fieldset>
          ) : <p className="note">Tổ chức này chưa có tên miền nào đã xác minh.</p>
        ) : (
          <>
            <Area label="Chuỗi chứng chỉ (PEM)" hint="Chứng chỉ của tên miền đứng đầu, tiếp theo là chứng chỉ trung gian" required rows={7} value={cert} set={setCert} placeholder="-----BEGIN CERTIFICATE-----" />
            <Area label="Khoá riêng (PEM)" hint="Được mã hoá trước khi lưu và không hiển thị lại" required rows={5} value={key} set={setKey} placeholder="-----BEGIN PRIVATE KEY-----" autoComplete="off" />
          </>
        )}
      </Form>
    </Dialog>
  )
}

export function Certs() {
  const f = useFilter()
  const can = useCan()
  const [mode, setMode] = useState<'acme' | 'upload' | null>(null)
  const q = useGet<S['Cert'][]>('/certificates' + qs({ org_id: f.get('org') }), { refetch: 10_000 })
  const del = useSave((id: string) => api('DELETE', '/certificates/' + id), 'Đã xoá chứng chỉ')
  const retry = useSave((id: string) => api('POST', `/certificates/${id}/retry`), 'Đang thử lại')
  const w = can('sites.write')
  const left = (c: S['Cert']) => (new Date(c.not_after!).getTime() - Date.now()) / 86400_000
  return (
    <>
      <Head title="Chứng chỉ">{w && <><Btn onClick={() => setMode('upload')}>Tải lên chứng chỉ</Btn><Btn kind="main" onClick={() => setMode('acme')}>Cấp tự động</Btn></>}</Head>
      <div className="filters"><OrgFilter value={f.get('org')} set={(org) => f.put({ org })} /></div>
      <ErrorNote error={q.error ?? retry.error} />
      {!q.data ? !q.error && <Loading /> : (
        <Card flush>
          {!q.data.length ? <Empty title="Chưa có chứng chỉ">Website cần chứng chỉ để phục vụ HTTPS. Có thể cấp tự động miễn phí hoặc tải lên chứng chỉ có sẵn.</Empty> : (
            <Table<S['Cert']> rows={q.data} cols={[
              { h: 'Tên miền', c: (c) => <>{c.domains.join(', ')}<small>{c.org_name}</small></> },
              { h: 'Nguồn', c: (c) => <>{c.source === 'acme' ? 'Cấp tự động' : 'Tải lên'}<small>{c.issuer}</small></> },
              { h: 'Trạng thái', c: (c) => <>
                {c.status === 'pending' ? <Badge tone="info">Đang yêu cầu</Badge> : c.status === 'failed' ? <Badge tone="bad">Không cấp được</Badge> : left(c) < 0 ? <Badge tone="bad">Đã hết hạn</Badge> : left(c) < 14 ? <Badge tone="warn">Sắp hết hạn</Badge> : <Badge tone="good">Đang dùng</Badge>}
                {c.error && <small>{c.error}</small>}
              </> },
              { h: 'Hết hạn', c: (c) => day(c.not_after) },
              ...(w ? [{ h: 'Thao tác', act: true, c: (c: S['Cert']) => <>
                {c.status === 'failed' && <Btn small kind="quiet" disabled={retry.isPending} onClick={() => retry.mutate(c.id)}>Thử lại</Btn>}
                <Confirm label="Xoá" title="Xoá chứng chỉ này?" body={`HTTPS của ${c.domains.join(', ')} sẽ ngừng hoạt động nếu không có chứng chỉ khác thay thế.`} action="Xoá chứng chỉ" run={() => del.mutateAsync(c.id)} busy={del.isPending} error={del.error} />
              </> }] : []),
            ]} />
          )}
        </Card>
      )}
      {mode && <CertForm mode={mode} close={() => setMode(null)} />}
    </>
  )
}

/* ---------- Thử request ---------- */
export function Inspect() {
  const [method, setMethod] = useState('GET')
  const [uri, setUri] = useState("/san-pham?id=1' or '1'='1")
  const [headers, setHeaders] = useState('')
  const [body, setBody] = useState('')
  const [site, setSite] = useState('')
  const run = useSave(() => {
    const h = Object.fromEntries(headers.split('\n').filter((l) => l.includes(':')).map((l) => [l.slice(0, l.indexOf(':')).trim(), l.slice(l.indexOf(':') + 1).trim()]))
    return api<S['InspectOutput']>('POST', '/tools/inspect', { method, uri, headers: h, body, site_id: site || null })
  })
  const r = run.data
  return (
    <>
      <Head title="Thử request" sub="Chạy bộ phát hiện tấn công trên một request giả định. Không có gì được gửi tới website. Danh sách IP và quy tắc riêng không áp dụng ở đây." />
      <div className="two">
        <Card>
          <Form submit="Kiểm tra" busy={run.isPending} error={run.error} onSubmit={() => run.mutate()}>
            <div className="cols">
              <Select label="Phương thức" value={method} set={setMethod} opts={['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => [m, m])} />
              <Field label="Dùng độ nhạy của"><SiteFilter value={site} set={setSite} any="Cấu hình mặc định" /></Field>
            </div>
            <Area label="Đường dẫn và query string" rows={2} required value={uri} set={setUri} />
            <Area label="Header" hint="Mỗi dòng dạng Tên: giá trị" rows={3} value={headers} set={setHeaders} placeholder="Content-Type: application/json" />
            <Area label="Nội dung" rows={6} value={body} set={setBody} />
          </Form>
        </Card>
        <Card title="Kết quả">
          {!r ? <p className="muted">Bấm kiểm tra để xem kết quả.</p> : (
            <div className="form">
              <p>{r.attack ? <Badge tone="bad">Bị coi là tấn công</Badge> : <Badge tone="good">Không phát hiện tấn công</Badge>} <span className="muted">sau {r.elapsed_us} µs</span></p>
              {r.findings.map((x, i) => (
                <dl className="kv" key={i}>
                  <dt>Loại</dt><dd>{CATEGORY[x.category] ?? x.category}</dd>
                  <dt>Quy tắc</dt><dd><code>{x.rule_id}</code></dd>
                  <dt>Vị trí</dt><dd><code>{x.location}</code></dd>
                  <dt>Đoạn khớp</dt><dd><code>{x.evidence}</code></dd>
                  <dt>Độ tin cậy</dt><dd>{x.confidence}/100</dd>
                </dl>
              ))}
            </div>
          )}
        </Card>
      </div>
    </>
  )
}
