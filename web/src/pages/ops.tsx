import { useState } from 'react'
import { api, qs, useGet, useSave, type Page, type S } from '../api'
import { look, TOPIC } from '../labels'
import { OrgFilter, useCan, useFilter, useMe } from '../me'
import { ago, Badge, Btn, Card, Checks, Confirm, Dialog, Empty, ErrorNote, Form, Head, Loading, num, Num, Pager, Secret, Switch, Table, Text, time, toast, type Opt } from '../ui'

type Hook = S['Hook']
type Node = S['Node']

const useTopics = (): Opt[] => (useMe().org_kind === 'platform' ? [...TOPIC, ['node_offline', 'Gateway mất kết nối']] : TOPIC)

function HookForm({ h, close, made }: { h?: Hook; close: () => void; made: (s: string) => void }) {
  const topics = useTopics()
  const [v, set] = useState({ name: h?.name ?? '', url: h?.url ?? '', topics: h?.topics ?? ['attack_spike', 'certificate_expiring'], spike_threshold: h?.spike_threshold ?? 100, enabled: h?.enabled ?? true })
  const put = (o: Partial<typeof v>) => set({ ...v, ...o })
  const save = useSave(() => api<S['NewHookResult'] | Hook>(h ? 'PUT' : 'POST', '/webhooks' + (h ? '/' + h.id : ''), v), 'Đã lưu webhook', (r) => { if ('secret' in r) made(r.secret); close() })
  return (
    <Dialog title={h ? 'Sửa webhook' : 'Thêm webhook'} close={close}>
      <Form submit="Lưu webhook" busy={save.isPending} error={save.error} close={close} onSubmit={() => save.mutate()}>
        <Text label="Tên" required value={v.name} set={(name) => put({ name })} />
        <Text label="Địa chỉ nhận" type="url" placeholder="https://" required value={v.url} set={(url) => put({ url })} />
        <Checks label="Cảnh báo khi" opts={topics} value={v.topics} set={(t) => put({ topics: t })} />
        {v.topics.includes('attack_spike') && <Num label="Ngưỡng tấn công" hint="Số request bị chặn trong 5 phút trên một website" min={1} value={v.spike_threshold} set={(spike_threshold) => put({ spike_threshold })} />}
        <Switch label="Đang bật" on={v.enabled} set={(enabled) => put({ enabled })} />
      </Form>
    </Dialog>
  )
}

export function Webhooks() {
  const topics = useTopics()
  const [edit, setEdit] = useState<Hook | 'new' | null>(null)
  const [secret, setSecret] = useState('')
  const q = useGet<Hook[]>('/webhooks')
  const del = useSave((id: string) => api('DELETE', '/webhooks/' + id), 'Đã xoá webhook')
  const test = useSave((id: string) => api<S['TestResult']>('POST', `/webhooks/${id}/test`), undefined, (r) => toast(r.ok ? r.detail : `Không gửi được: ${r.detail}`, !r.ok))
  return (
    <>
      <Head title="Cảnh báo webhook" sub={<>Gửi JSON tới địa chỉ của bạn khi có sự cố. Chữ ký nằm trong header <code>X-HWAF-Signature</code>.</>}><Btn kind="main" onClick={() => setEdit('new')}>Thêm webhook</Btn></Head>
      <ErrorNote error={q.error ?? test.error} />
      {!q.data ? !q.error && <Loading /> : (
        <Card flush>
          {!q.data.length ? <Empty title="Chưa có webhook nào">Thêm webhook để nhận cảnh báo qua hệ thống trực hoặc nhóm chat của bạn.</Empty> : (
            <Table<Hook> rows={q.data} cols={[
              { h: 'Webhook', c: (h) => <>{h.name}<small>{h.url}</small></> },
              { h: 'Cảnh báo khi', c: (h) => h.topics.map((t) => look(topics, t)).join(', ') },
              { h: 'Lần gửi gần nhất', c: (h) => (!h.last_sent_at ? 'Chưa gửi' : <>{h.last_status === 'ok' ? <Badge tone="good">Thành công</Badge> : <Badge tone="bad">Lỗi</Badge>}<small>{ago(h.last_sent_at)}{h.last_status !== 'ok' && `, ${h.last_status}`}</small></>) },
              { h: 'Trạng thái', c: (h) => (h.enabled ? <Badge tone="good">Bật</Badge> : <Badge>Tắt</Badge>) },
              { h: 'Thao tác', act: true, c: (h) => <>
                <Btn small kind="quiet" busy={test.isPending && test.variables === h.id} onClick={() => test.mutate(h.id)}>Gửi thử</Btn>
                <Btn small kind="quiet" onClick={() => setEdit(h)}>Sửa</Btn>
                <Confirm label="Xoá" title={`Xoá webhook ${h.name}?`} body="Bạn sẽ không nhận cảnh báo qua địa chỉ này nữa." action="Xoá webhook" run={() => del.mutateAsync(h.id)} busy={del.isPending} error={del.error} />
              </> },
            ]} />
          )}
        </Card>
      )}
      {edit && <HookForm h={edit === 'new' ? undefined : edit} close={() => setEdit(null)} made={setSecret} />}
      {secret && <Secret title="Khoá ký webhook" note="Dùng khoá này để kiểm tra chữ ký của mỗi cảnh báo. Khoá không hiển thị lại." value={secret} close={() => setSecret('')} />}
    </>
  )
}

export function Nodes() {
  const can = useCan()
  const [add, setAdd] = useState(false)
  const [name, setName] = useState('')
  const [region, setRegion] = useState('')
  const [token, setToken] = useState('')
  const q = useGet<Node[]>('/nodes', { refetch: 10_000 })
  const save = useSave(() => api<S['NewNodeResult']>('POST', '/nodes', { name, region }), undefined, (r) => { setAdd(false); setName(''); setRegion(''); setToken(r.token) })
  const del = useSave((id: string) => api('DELETE', '/nodes/' + id), 'Đã gỡ gateway')
  const w = can('nodes.write')
  return (
    <>
      <Head title="Gateway" sub="Các máy nhận lưu lượng. Khi mất kết nối với control plane, gateway vẫn chạy tiếp bằng cấu hình gần nhất.">{w && <Btn kind="main" onClick={() => setAdd(true)}>Thêm gateway</Btn>}</Head>
      <ErrorNote error={q.error} />
      {!q.data ? !q.error && <Loading /> : (
        <Card flush>
          {!q.data.length ? <Empty title="Chưa có gateway nào">Thêm gateway để lấy token, rồi khởi động tiến trình waf-gateway với token đó.</Empty> : (
            <Table<Node> rows={q.data} cols={[
              { h: 'Gateway', c: (n) => <>{n.name}<small>{[n.region, n.last_ip].filter(Boolean).join(', ')}</small></> },
              { h: 'Trạng thái', c: (n) => <>{!n.last_seen_at ? <Badge>Chưa kết nối</Badge> : n.online ? <Badge tone="good">Trực tuyến</Badge> : <Badge tone="bad">Mất kết nối</Badge>}<small>{ago(n.last_seen_at)}</small></> },
              { h: 'Cấu hình', c: (n) => (n.config_version == null ? 'Chưa nhận' : n.config_version >= n.latest_version ? 'Mới nhất' : `Chậm ${n.latest_version - n.config_version} phiên bản`) },
              { h: 'Phiên bản', c: (n) => n.version ?? 'Chưa rõ' },
              { h: 'Sự kiện bị bỏ', num: true, c: (n) => num(n.dropped_events) },
              ...(w ? [{ h: 'Thao tác', act: true, c: (n: Node) => <Confirm label="Gỡ" title={`Gỡ gateway ${n.name}?`} body="Token bị thu hồi ngay. Gateway vẫn phục vụ bằng cấu hình cũ cho tới khi bạn tắt nó, nên hãy bỏ nó khỏi DNS." action="Gỡ gateway" run={() => del.mutateAsync(n.id)} busy={del.isPending} error={del.error} /> }] : []),
            ]} />
          )}
        </Card>
      )}
      {add && <Dialog title="Thêm gateway" close={() => setAdd(false)}>
        <Form submit="Tạo token" busy={save.isPending} error={save.error} close={() => setAdd(false)} onSubmit={() => save.mutate()}>
          <Text label="Tên" placeholder="hn-1" required value={name} set={setName} />
          <Text label="Khu vực" placeholder="Hà Nội" value={region} set={setRegion} />
        </Form>
      </Dialog>}
      {token && <Secret title="Token gateway" note={<>Đặt giá trị này vào biến <code>WAF_NODE_TOKEN</code> trên máy gateway. Token không hiển thị lại.</>} value={token} close={() => setToken('')} />}
    </>
  )
}

export function Audit() {
  const f = useFilter()
  const [text, setText] = useState(f.get('q'))
  const q = useGet<Page<S['Audit']>>('/audit-logs' + qs({ org_id: f.get('org'), q: f.get('q'), page: f.page, per_page: 50 }))
  return (
    <>
      <Head title="Nhật ký hoạt động" sub="Ai đã thay đổi gì, khi nào, từ đâu." />
      <form className="filters" onSubmit={(e) => { e.preventDefault(); f.put({ q: text.trim() }) }}>
        <OrgFilter value={f.get('org')} set={(org) => f.put({ org })} />
        <input aria-label="Người thực hiện, thao tác hoặc đối tượng" placeholder="Người, thao tác hoặc đối tượng" value={text} onChange={(e) => setText(e.target.value)} />
        <Btn submit>Tìm</Btn>
      </form>
      <ErrorNote error={q.error} />
      {!q.data ? !q.error && <Loading /> : (
        <Card flush>
          {!q.data.data.length ? <Empty title="Không có hoạt động nào khớp" /> : (
            <Table<S['Audit']> rows={q.data.data} cols={[
              { h: 'Thời điểm', c: (x) => <span className="nowrap">{time(x.ts)}</span> },
              { h: 'Người thực hiện', c: (x) => <>{x.actor}<small>{x.ip}</small></> },
              { h: 'Thao tác', c: (x) => <code>{x.action}</code> },
              { h: 'Đối tượng', c: (x) => <>{x.target}<small>{x.org_name}</small></> },
              { h: 'Chi tiết', c: (x) => (Object.keys(x.detail).length ? <details><summary>Xem</summary><code>{JSON.stringify(x.detail)}</code></details> : '') },
            ]} />
          )}
        </Card>
      )}
      {q.data && <Pager page={q.data.page} per={q.data.per_page} total={q.data.total} go={(p) => f.put({ page: String(p) })} />}
    </>
  )
}

function BrandingForm({ org }: { org: S['Org'] }) {
  const [v, set] = useState(org.branding)
  const put = (o: Partial<typeof v>) => set({ ...v, ...o })
  const save = useSave(() => api('PATCH', '/organizations/' + org.id, { branding: v }), 'Đã lưu thương hiệu')
  return (
    <Card>
      <Form submit="Lưu thương hiệu" busy={save.isPending} error={save.error} onSubmit={() => save.mutate()}>
        <Text label="Tên hiển thị" hint="Xuất hiện trên trang đăng nhập và trang chặn mà khách truy cập nhìn thấy" maxLength={60} value={v.name} set={(name) => put({ name })} />
        <Text label="Logo" type="url" placeholder="https://" value={v.logo_url} set={(logo_url) => put({ logo_url })} />
        <Text label="Màu nhấn" placeholder="#12566b" pattern="#[0-9a-fA-F]{6}" value={v.color} set={(color) => put({ color })} />
        <Text label="Email hỗ trợ" type="email" value={v.support_email} set={(support_email) => put({ support_email })} />
        <p className="muted">{org.panel_domain ? <>Giao diện riêng của bạn: <code>{org.panel_domain}</code></> : 'Liên hệ nhà cung cấp để gắn tên miền giao diện riêng.'}</p>
      </Form>
    </Card>
  )
}

export function Branding() {
  const q = useGet<S['Org']>('/organizations/' + useMe().org_id)
  return <><Head title="Thương hiệu" /><ErrorNote error={q.error} />{q.data ? <BrandingForm key={q.data.id} org={q.data} /> : !q.error && <Loading />}</>
}
