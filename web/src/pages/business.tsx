import { useState } from 'react'
import { Link } from 'react-router'
import { api, qs, useGet, useSave, type Page, type S } from '../api'
import { KIND } from '../labels'
import { OrgPick, useCan, useFilter, useMe, useMeta, useOrgs } from '../me'
import { Badge, Btn, Card, Checks, compact, Confirm, day, Dialog, Empty, ErrorNote, Form, Head, Loading, num, Num, Pager, Select, Switch, Table, Text } from '../ui'

type Org = S['Org']
type Plan = S['Plan']

function Meter({ used, max }: { used: number; max?: number | null }) {
  if (!max) return <>{compact(used)}</>
  const p = Math.min(100, (used / max) * 100)
  return <>{compact(used)} / {compact(max)}<div className={'meter' + (p >= 90 ? ' hi' : '')}><i style={{ width: `${p}%` }} /></div></>
}

function OrgForm({ kind, o, close }: { kind: string; o?: Org; close: (created?: Org) => void }) {
  const me = useMe()
  const [parent, setParent] = useState(o?.parent_id ?? me.org_id)
  const plans = useGet<Plan[]>('/plans?org_id=' + parent).data?.filter((p) => p.kind === kind && (p.active || p.id === o?.plan_id)) ?? []
  const [name, setName] = useState(o?.name ?? '')
  const [plan, setPlan] = useState(o?.plan_id ?? '')
  const [ref, setRef] = useState(o?.external_ref ?? '')
  const [active, setActive] = useState(o?.status !== 'suspended')
  const [priv, setPriv] = useState(o?.allow_private_upstream ?? false)
  const [panel, setPanel] = useState(o?.panel_domain ?? '')
  const chosen = plans.some((p) => p.id === plan) ? plan : plans[0]?.id ?? ''
  const save = useSave(() => {
    if (!o) return api<Org>('POST', '/organizations', { name, kind, parent_id: parent, plan_id: chosen, external_ref: ref || null })
    return api<Org>('PATCH', '/organizations/' + o.id, { name, status: active ? 'active' : 'suspended', plan_id: chosen !== o.plan_id ? chosen : null, external_ref: ref, ...(me.org_kind === 'platform' ? { allow_private_upstream: priv, ...(kind === 'reseller' ? { panel_domain: panel } : {}) } : {}) })
  }, 'Đã lưu', (r) => close(o ? undefined : r))
  const label = KIND[kind].toLowerCase()
  return (
    <Dialog title={o ? `Sửa ${o.name}` : `Thêm ${label}`} close={() => close()}>
      <Form submit={o ? 'Lưu thay đổi' : `Thêm ${label}`} busy={save.isPending} error={save.error} close={() => close()} onSubmit={() => save.mutate()}>
        <Text label="Tên" required value={name} set={setName} />
        {!o && kind === 'client' && me.org_kind === 'platform' && <OrgPick label="Đơn vị quản lý" only="reseller" value={parent} set={(p) => { setParent(p); setPlan('') }} />}
        {plans.length ? <Select label="Gói dịch vụ" value={chosen} set={setPlan} opts={plans.map((p) => [p.id, `${p.name}, ${num(p.max_sites)} website`])} /> : <p className="note">Chưa có gói nào dành cho {label} do đơn vị quản lý này phát hành. Hãy tạo gói trước.</p>}
        <Text label="Mã tham chiếu" hint="Mã khách hàng trong hệ thống billing, không bắt buộc" value={ref} set={setRef} />
        {o && <Switch label="Đang hoạt động" hint="Khi tạm ngưng, website trả về lỗi 503 và người dùng không đăng nhập được." on={active} set={setActive} />}
        {o && me.org_kind === 'platform' && <Switch label="Cho phép máy chủ gốc trong mạng nội bộ" hint="Chỉ bật cho khách hàng có máy chủ trong cùng mạng riêng với gateway." on={priv} set={setPriv} />}
        {o && me.org_kind === 'platform' && kind === 'reseller' && <Text label="Tên miền giao diện riêng" hint="Trỏ tên miền này về control plane để trang đăng nhập mang thương hiệu của đại lý" value={panel} set={setPanel} />}
      </Form>
    </Dialog>
  )
}

export function Orgs({ kind }: { kind: string }) {
  const f = useFilter()
  const can = useCan()
  const me = useMe()
  const resellers = useOrgs().filter((o) => o.kind === 'reseller')
  const [text, setText] = useState(f.get('q'))
  const [edit, setEdit] = useState<Org | 'new' | null>(null)
  const [made, setMade] = useState<Org | null>(null)
  const q = useGet<Page<Org>>('/organizations' + qs({ kind, q: f.get('q'), org_id: f.get('cha'), page: f.page }))
  const del = useSave((id: string) => api('DELETE', '/organizations/' + id), 'Đã xoá')
  const label = KIND[kind]
  const w = can('orgs.write')
  return (
    <>
      <Head title={label}>{w && <Btn kind="main" onClick={() => setEdit('new')}>Thêm {label.toLowerCase()}</Btn>}</Head>
      <form className="filters" onSubmit={(e) => { e.preventDefault(); f.put({ q: text.trim() }) }}>
        {kind === 'client' && me.org_kind === 'platform' && <select aria-label="Đơn vị quản lý" value={f.get('cha')} onChange={(e) => f.put({ cha: e.target.value })}><option value="">Mọi đơn vị quản lý</option><option value={me.org_id}>{me.org_name}</option>{resellers.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}</select>}
        <input aria-label="Tên hoặc mã tham chiếu" placeholder="Tên hoặc mã tham chiếu" value={text} onChange={(e) => setText(e.target.value)} />
        <Btn submit>Tìm</Btn>
      </form>
      {made && <p className="note">Đã tạo {made.name}. Bước tiếp theo: <Link to={`/nguoi-dung?tao=${made.id}`}>tạo tài khoản quản trị cho họ</Link>.</p>}
      <ErrorNote error={q.error} />
      {!q.data ? !q.error && <Loading /> : (
        <Card flush>
          {!q.data.data.length ? <Empty title={`Chưa có ${label.toLowerCase()} nào khớp`} /> : (
            <Table<Org> rows={q.data.data} cols={[
              { h: 'Tên', c: (o) => <>{o.name}{o.external_ref && <small>Mã {o.external_ref}</small>}</> },
              ...(kind === 'client' && me.org_kind === 'platform' ? [{ h: 'Quản lý bởi', c: (o: Org) => o.parent_name }] : []),
              { h: 'Gói', c: (o) => o.plan_name },
              ...(kind === 'reseller' ? [{ h: 'Khách hàng', num: true, c: (o: Org) => <Meter used={o.client_count} max={o.max_clients} /> }] : []),
              { h: 'Website', num: true, c: (o) => <Meter used={o.site_count} max={o.max_sites} /> },
              { h: 'Request tháng này', num: true, c: (o) => <Meter used={o.requests_month} max={o.monthly_requests} /> },
              { h: 'Trạng thái', c: (o) => <>{o.status === 'active' ? <Badge tone="good">Hoạt động</Badge> : <Badge tone="warn">Tạm ngưng</Badge>}<small>Từ {day(o.created_at)}</small></> },
              { h: 'Thao tác', act: true, c: (o) => <>
                <Link to={`/website?org=${o.id}`}>Website</Link>
                {w && <Btn small kind="quiet" onClick={() => setEdit(o)}>Sửa</Btn>}
                {w && <Confirm label="Xoá" title={`Xoá ${o.name}?`} body="Người dùng, vai trò và chứng chỉ của tổ chức sẽ bị xoá. Cần xoá website và khách hàng bên dưới trước." action="Xoá vĩnh viễn" run={() => del.mutateAsync(o.id)} busy={del.isPending} error={del.error} />}
              </> },
            ]} />
          )}
        </Card>
      )}
      {q.data && <Pager page={q.data.page} per={q.data.per_page} total={q.data.total} go={(p) => f.put({ page: String(p) })} />}
      {edit && <OrgForm kind={kind} o={edit === 'new' ? undefined : edit} close={(c) => { setEdit(null); if (c) setMade(c) }} />}
    </>
  )
}

function PlanForm({ p, close }: { p?: Plan; close: () => void }) {
  const me = useMe()
  const meta = useMeta()
  const [v, set] = useState({ kind: p?.kind ?? 'client', name: p?.name ?? '', max_sites: p?.max_sites ?? 5, max_clients: p?.max_clients ?? 0, max_rules: p?.max_rules ?? 50, monthly_requests: p?.monthly_requests ?? 10_000_000, retention_days: p?.retention_days ?? 30, features: p?.features ?? [], price_vnd: p?.price_vnd ?? 0, active: p?.active ?? true })
  const put = (o: Partial<typeof v>) => set({ ...v, ...o })
  const save = useSave(() => api(p ? 'PUT' : 'POST', '/plans' + (p ? '/' + p.id : ''), v), 'Đã lưu gói', close)
  const feats = (meta?.features ?? []).filter((f) => me.org_kind === 'platform' || me.features.includes(f.key)).filter((f) => v.kind === 'reseller' || f.key !== 'white_label')
  return (
    <Dialog wide title={p ? `Sửa gói ${p.name}` : 'Tạo gói dịch vụ'} close={close}>
      <Form submit="Lưu gói" busy={save.isPending} error={save.error} close={close} onSubmit={() => save.mutate()}>
        <div className="cols">
          <Text label="Tên gói" required value={v.name} set={(name) => put({ name })} />
          {!p && me.org_kind === 'platform' && <Select label="Dành cho" value={v.kind} set={(kind) => put({ kind })} opts={[['client', 'Khách hàng'], ['reseller', 'Đại lý']]} />}
          <Num label="Giá mỗi tháng (đồng)" min={0} value={v.price_vnd} set={(price_vnd) => put({ price_vnd })} />
        </div>
        <div className="cols">
          <Num label="Số website" min={0} value={v.max_sites} set={(max_sites) => put({ max_sites })} />
          {v.kind === 'reseller' && <Num label="Số khách hàng" min={0} value={v.max_clients} set={(max_clients) => put({ max_clients })} />}
          <Num label="Số quy tắc riêng" min={0} value={v.max_rules} set={(max_rules) => put({ max_rules })} />
          <Num label="Request mỗi tháng" hint="Vượt mức chỉ cảnh báo, không ngắt dịch vụ" min={0} value={v.monthly_requests} set={(monthly_requests) => put({ monthly_requests })} />
          <Num label="Lưu sự kiện (ngày)" min={1} value={v.retention_days} set={(retention_days) => put({ retention_days })} />
        </div>
        <Checks label="Tính năng" opts={feats.map((f) => [f.key, f.label])} value={v.features} set={(features) => put({ features })} />
        <Switch label="Đang bán" hint="Khi tắt, không gán được gói cho tổ chức mới; tổ chức đang dùng không bị ảnh hưởng." on={v.active} set={(active) => put({ active })} />
        {p && p.org_count > 0 && <p className="note">Thay đổi có hiệu lực ngay với {p.org_count} tổ chức đang dùng gói này.</p>}
      </Form>
    </Dialog>
  )
}

export function Plans() {
  const can = useCan()
  const meta = useMeta()
  const [edit, setEdit] = useState<Plan | 'new' | null>(null)
  const q = useGet<Plan[]>('/plans')
  const del = useSave((id: string) => api('DELETE', '/plans/' + id), 'Đã xoá gói')
  const w = can('plans.write')
  return (
    <>
      <Head title="Gói dịch vụ" sub="Các gói do tổ chức của bạn phát hành cho cấp dưới.">{w && <Btn kind="main" onClick={() => setEdit('new')}>Tạo gói</Btn>}</Head>
      <ErrorNote error={q.error} />
      {!q.data ? !q.error && <Loading /> : (
        <Card flush>
          {!q.data.length ? <Empty title="Chưa có gói nào">Cần ít nhất một gói trước khi thêm khách hàng.</Empty> : (
            <Table<Plan> rows={q.data} cols={[
              { h: 'Gói', c: (p) => <>{p.name}<small>{KIND[p.kind]}{!p.active && ', ngừng bán'}</small></> },
              { h: 'Giá mỗi tháng', num: true, c: (p) => (p.price_vnd ? `${num(p.price_vnd)} đ` : 'Chưa đặt') },
              { h: 'Website', num: true, c: (p) => num(p.max_sites) },
              { h: 'Quy tắc', num: true, c: (p) => num(p.max_rules) },
              { h: 'Request mỗi tháng', num: true, c: (p) => compact(p.monthly_requests) },
              { h: 'Lưu sự kiện', num: true, c: (p) => `${p.retention_days} ngày` },
              { h: 'Tính năng', c: (p) => p.features.map((k) => meta?.features.find((f) => f.key === k)?.label ?? k).join(', ') || 'Cơ bản' },
              { h: 'Đang dùng', num: true, c: (p) => num(p.org_count) },
              ...(w ? [{ h: 'Thao tác', act: true, c: (p: Plan) => <><Btn small kind="quiet" onClick={() => setEdit(p)}>Sửa</Btn>{p.org_count === 0 && <Confirm label="Xoá" title={`Xoá gói ${p.name}?`} body="Chưa có tổ chức nào dùng gói này." action="Xoá gói" run={() => del.mutateAsync(p.id)} busy={del.isPending} error={del.error} />}</> }] : []),
            ]} />
          )}
        </Card>
      )}
      {edit && <PlanForm p={edit === 'new' ? undefined : edit} close={() => setEdit(null)} />}
    </>
  )
}
