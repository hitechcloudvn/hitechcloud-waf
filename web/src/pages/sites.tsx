import { useState } from 'react'
import { Link, NavLink, useNavigate, useParams } from 'react-router'
import { api, qs, useGet, useSave, type Page, type S } from '../api'
import { BOT_ACTION, CATEGORY, MODE, SENS } from '../labels'
import { OrgFilter, OrgPick, useCan, useFilter, useMe, useMeta } from '../me'
import { ago, Area, Badge, Btn, Card, Checks, Confirm, Copy, Dialog, Empty, ErrorNote, Form, Head, Loading, num, Num, Pager, Select, Switch, Table, Text, type Opt } from '../ui'

type Site = S['Site']
type Policy = S['Policy']
const lines = (s: string) => s.split(/[\s,]+/).filter(Boolean)

function Status({ s }: { s: Site }) {
  if (!s.enabled) return <Badge>Đã tắt</Badge>
  if (!s.domains.some((d) => d.verified_at)) return <Badge tone="warn">Chờ xác minh tên miền</Badge>
  const [l, t] = MODE[s.policy.mode]
  return <Badge tone={t}>{l}</Badge>
}

function Upstreams({ value, set }: { value: S['Upstream'][]; set: (v: S['Upstream'][]) => void }) {
  const put = (i: number, o: Partial<S['Upstream']>) => set(value.map((u, k) => (k === i ? { ...u, ...o } : u)))
  return (
    <fieldset className="form">
      <legend>Máy chủ gốc</legend>
      {value.map((u, i) => (
        <div className="up" key={i}>
          <input aria-label="Địa chỉ" placeholder="IP hoặc tên miền máy chủ gốc" required value={u.host} onChange={(e) => put(i, { host: e.target.value })} />
          <input aria-label="Cổng" type="number" min={1} max={65535} required value={u.port || ''} onChange={(e) => put(i, { port: e.target.valueAsNumber || 0 })} />
          <label><input type="checkbox" checked={!!u.tls} onChange={(e) => put(i, { tls: e.target.checked, port: e.target.checked && u.port === 80 ? 443 : !e.target.checked && u.port === 443 ? 80 : u.port })} /> HTTPS</label>
          {value.length > 1 ? <Btn small kind="quiet" onClick={() => set(value.filter((_, k) => k !== i))}>Bỏ</Btn> : <span />}
          {u.tls && <label style={{ gridColumn: '1 / -1', whiteSpace: 'normal' }}><input type="checkbox" checked={u.tls_verify !== false} onChange={(e) => put(i, { tls_verify: e.target.checked })} /> Kiểm tra chứng chỉ của máy chủ gốc (chỉ tắt nếu máy chủ dùng chứng chỉ tự ký)</label>}
        </div>
      ))}
      <div><Btn small onClick={() => set([...value, { host: '', port: 80, tls: false, tls_verify: true }])}>Thêm máy chủ</Btn></div>
    </fieldset>
  )
}

function Create({ close }: { close: () => void }) {
  const me = useMe()
  const go = useNavigate()
  const [org, setOrg] = useState(me.org_id)
  const [name, setName] = useState('')
  const [domains, setDomains] = useState('')
  const [ups, setUps] = useState<S['Upstream'][]>([{ host: '', port: 80, tls: false, tls_verify: true }])
  const save = useSave(() => api<Site>('POST', '/sites', { org_id: org, name: name || lines(domains)[0], domains: lines(domains), upstreams: ups }), 'Đã thêm website', (s) => go(`/website/${s.id}`))
  return (
    <Dialog title="Thêm website" close={close}>
      <Form submit="Thêm website" busy={save.isPending} error={save.error} close={close} onSubmit={() => save.mutate()}>
        <OrgPick value={org} set={setOrg} label="Thuộc tổ chức" />
        <Area label="Tên miền" hint="Mỗi dòng một tên miền. Dùng *.example.vn cho mọi tên miền con." required rows={3} value={domains} set={setDomains} />
        <Text label="Tên gọi" hint="Bỏ trống để dùng tên miền đầu tiên" value={name} set={setName} />
        <Upstreams value={ups} set={setUps} />
      </Form>
    </Dialog>
  )
}

export function Sites() {
  const f = useFilter()
  const can = useCan()
  const me = useMe()
  const [q, setQ] = useState(f.get('q'))
  const r = useGet<Page<Site>>('/sites' + qs({ org_id: f.get('org'), q: f.get('q'), page: f.page }))
  const add = can('sites.write') && <Btn kind="main" onClick={() => f.put({ tao: '1' })}>Thêm website</Btn>
  return (
    <>
      <Head title="Website">{add}</Head>
      <form className="filters" onSubmit={(e) => { e.preventDefault(); f.put({ q: q.trim() }) }}>
        <OrgFilter value={f.get('org')} set={(org) => f.put({ org })} />
        <input aria-label="Tìm theo tên hoặc tên miền" placeholder="Tên hoặc tên miền" value={q} onChange={(e) => setQ(e.target.value)} />
        <Btn submit>Tìm</Btn>
      </form>
      <ErrorNote error={r.error} />
      {!r.data ? !r.error && <Loading /> : (
        <Card flush>
          {!r.data.data.length ? <Empty title={f.get('q') || f.get('org') ? 'Không có website nào khớp' : 'Chưa có website nào'}>Thêm website để gateway bắt đầu lọc lưu lượng.</Empty> : (
            <Table<Site> rows={r.data.data} cols={[
              { h: 'Website', c: (s) => <><Link to={`/website/${s.id}`}>{s.name}</Link><small>{s.domains.slice(0, 3).map((d) => d.domain).join(', ')}{s.domains.length > 3 && ` và ${s.domains.length - 3} tên miền khác`}</small></> },
              ...(me.org_kind === 'client' ? [] : [{ h: 'Tổ chức', c: (s: Site) => s.org_name }]),
              { h: 'Trạng thái', c: (s) => <><Status s={s} />{s.policy.under_attack && <small>Đang bật chế độ khẩn cấp</small>}</> },
              { h: 'Request 24 giờ', num: true, c: (s) => num(s.requests_24h) },
              { h: 'Bị chặn 24 giờ', num: true, c: (s) => num(s.blocked_24h) },
            ]} />
          )}
        </Card>
      )}
      {r.data && <Pager page={r.data.page} per={r.data.per_page} total={r.data.total} go={(p) => f.put({ page: String(p) })} />}
      {f.get('tao') && can('sites.write') && <Create close={() => f.put({ tao: '' })} />}
    </>
  )
}

/* ---------- Trang chi tiết ---------- */
const TABS: [string, string, string?][] = [['', 'Tên miền và DNS'], ['bao-ve', 'Mức bảo vệ'], ['may-chu', 'Máy chủ gốc'], ['thong-bao', 'Bảo trì và trang chặn'], ['tan-suat', 'Giới hạn tần suất', 'rules.read'], ['cai-dat', 'Cài đặt', 'sites.write']]

export function SitePage() {
  const { id, tab = '' } = useParams()
  const can = useCan()
  const q = useGet<Site>('/sites/' + id)
  if (!q.data) return q.error ? <><Head title="Website" /><ErrorNote error={q.error} /></> : <Loading />
  const s = q.data
  const tabs = TABS.filter((t) => !t[2] || can(t[2]))
  return (
    <>
      <Head title={s.name} sub={<Status s={s} />}>
        <Link to={`/?site=${s.id}`}>Xem thống kê</Link>
        <Link to={`/su-kien?site=${s.id}`}>Xem sự kiện</Link>
        {can('rules.read') && <Link to={`/quy-tac?site=${s.id}`}>Quy tắc riêng</Link>}
      </Head>
      <nav className="tabs" aria-label="Mục của website">{tabs.map(([p, l]) => <NavLink key={p} end to={`/website/${s.id}${p && '/' + p}`}>{l}</NavLink>)}</nav>
      {tab === '' && <Domains s={s} />}
      {tab === 'bao-ve' && <Protection key={s.updated_at} s={s} />}
      {tab === 'may-chu' && <Origin key={s.updated_at} s={s} />}
      {tab === 'thong-bao' && <Notices key={s.updated_at} s={s} />}
      {tab === 'tan-suat' && <Limits s={s} />}
      {tab === 'cai-dat' && can('sites.write') && <Settings key={s.updated_at} s={s} />}
    </>
  )
}

function Domains({ s }: { s: Site }) {
  const can = useCan()
  const meta = useMeta()
  const [d, set] = useState('')
  const base = `/sites/${s.id}/domains`
  const add = useSave(() => api('POST', base, { domain: d }), 'Đã thêm tên miền', () => set(''))
  const verify = useSave((a: { id: string; force: boolean }) => api('POST', `${base}/${a.id}/verify`, { force: a.force }), 'Đã xác minh, gateway bắt đầu phục vụ tên miền này')
  const del = useSave((x: string) => api('DELETE', `${base}/${x}`), 'Đã gỡ tên miền')
  const w = can('sites.write')
  const edge = meta?.edge_targets ?? []
  return (
    <div className="stack">
      {s.domains.map((x) => (
        <Card key={x.id} title={x.domain} actions={<>
          {x.verified_at ? <Badge tone="good">Đã xác minh</Badge> : <Badge tone="warn">Chưa xác minh</Badge>}
          {w && <Confirm label="Gỡ" title={`Gỡ ${x.domain}?`} body="Gateway sẽ ngừng phục vụ tên miền này ngay. Hãy trỏ DNS đi nơi khác trước." action="Gỡ tên miền" run={() => del.mutateAsync(x.id)} busy={del.isPending} error={del.error} />}
        </>}>
          {x.verified_at ? (
            edge.length ? <div className="form"><p>Trỏ DNS của {x.domain} về gateway để lưu lượng đi qua WAF:</p>{edge.map((e) => <Copy key={e} value={e} />)}</div>
              : <p className="muted">Trỏ DNS của tên miền này về gateway để lưu lượng đi qua WAF. Quản trị nền tảng chưa khai báo địa chỉ gateway.</p>
          ) : (
            <div className="form">
              <p>Tạo bản ghi TXT sau tại nhà cung cấp DNS để chứng minh bạn quản lý tên miền, rồi bấm kiểm tra.</p>
              <dl className="kv"><dt>Tên bản ghi</dt><dd><Copy value={x.txt_name} /></dd><dt>Giá trị</dt><dd><Copy value={x.txt_value} /></dd></dl>
              {verify.variables?.id === x.id && <ErrorNote error={verify.error} />}
              {w && <div className="row">
                <Btn kind="main" busy={verify.isPending} onClick={() => verify.mutate({ id: x.id, force: false })}>Kiểm tra bản ghi</Btn>
                {can('domains.override') && <Btn disabled={verify.isPending} onClick={() => verify.mutate({ id: x.id, force: true })}>Duyệt không cần DNS</Btn>}
              </div>}
            </div>
          )}
        </Card>
      ))}
      {w && <Card title="Thêm tên miền">
        <Form submit="Thêm tên miền" busy={add.isPending} error={add.error} onSubmit={() => add.mutate()}>
          <Text label="Tên miền" placeholder="www.example.vn" required value={d} set={set} />
        </Form>
      </Card>}
    </div>
  )
}

function usePatch(s: Site, done: string) {
  return useSave((b: S['EditSite']) => api('PATCH', `/sites/${s.id}`, b), done)
}

function Protection({ s }: { s: Site }) {
  const can = useCan()
  const [p, setP] = useState<Policy>(s.policy)
  const [countries, setCountries] = useState(s.policy.geo.countries.join(', '))
  const [proxies, setProxies] = useState(s.policy.real_ip.trusted_proxies.join('\n'))
  const [mb, setMb] = useState(s.policy.max_body_bytes / 1048576)
  const meta = useMeta()
  const save = usePatch(s, 'Đã lưu. Gateway áp dụng trong vài giây')
  const put = (o: Partial<Policy>) => setP({ ...p, ...o })
  const w = can('sites.write')
  const submit = () => save.mutate({
    policy: { ...p, max_body_bytes: Math.round(mb * 1048576), geo: { ...p.geo, countries: lines(countries).map((c) => c.toUpperCase()) }, real_ip: { header: p.real_ip.header || null, trusted_proxies: lines(proxies) } },
  } as S['EditSite'])
  return (
    <Form submit="Lưu mức bảo vệ" busy={save.isPending} error={save.error} onSubmit={submit}>
      <fieldset disabled={!w} className="stack">
        <Card title="Chế độ">
          <div className="form">
            <Select label="Khi phát hiện tấn công" value={p.mode} set={(v) => put({ mode: v as Policy['mode'] })} opts={[['block', 'Chặn request'], ['monitor', 'Chỉ ghi nhận, vẫn cho qua'], ['off', 'Tắt bảo vệ']]} hint="Với website mới, có thể để chế độ ghi nhận vài ngày để xem có báo nhầm không rồi chuyển sang chặn." />
            <Switch label="Chế độ khẩn cấp" hint="Mọi khách phải qua bước kiểm tra trình duyệt trước khi vào website. Bật khi đang bị tấn công dồn dập; API và ứng dụng di động sẽ không truy cập được." on={p.under_attack} set={(v) => put({ under_attack: v })} />
            <Switch label="Thử thách trình duyệt đáng ngờ" hint="Chỉ yêu cầu kiểm tra với công cụ tự động hoặc trình duyệt thiếu thông tin." on={p.bot_challenge} set={(v) => put({ bot_challenge: v })} />
          </div>
        </Card>
        <Card title="Độ nhạy theo loại tấn công" sub="Độ nhạy cao phát hiện nhiều hơn nhưng dễ báo nhầm hơn.">
          <div className="cols" style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(230px, 1fr))' }}>
            {(meta?.attack_categories ?? Object.keys(p.sensitivity)).map((c) => (
              <Select key={c} label={CATEGORY[c] ?? c} value={p.sensitivity[c] ?? 'medium'} set={(v) => put({ sensitivity: { ...p.sensitivity, [c]: v as S['Sensitivity'] } })} opts={SENS} />
            ))}
          </div>
        </Card>
        <Card title="Tự động cấm IP">
          <div className="form">
            <Switch label="Cấm tạm thời IP bị chặn nhiều lần" on={p.auto_ban.enabled} set={(v) => put({ auto_ban: { ...p.auto_ban, enabled: v } })} />
            {p.auto_ban.enabled && <div className="cols">
              <Num label="Số lần bị chặn" min={1} value={p.auto_ban.threshold} set={(v) => put({ auto_ban: { ...p.auto_ban, threshold: v } })} />
              <Num label="Trong bao nhiêu giây" min={1} max={3600} value={p.auto_ban.window_secs} set={(v) => put({ auto_ban: { ...p.auto_ban, window_secs: v } })} />
              <Num label="Thời gian cấm (giây)" min={1} max={2592000} value={p.auto_ban.ban_secs} set={(v) => put({ auto_ban: { ...p.auto_ban, ban_secs: v } })} />
            </div>}
          </div>
        </Card>
        <Card title="Bot và dữ liệu IP xấu">
          <div className="form">
            <div className="cols">
              <Select label="Bot thu thập dữ liệu cho AI" hint="GPTBot, ClaudeBot, Bytespider, CCBot và các bot tương tự" value={p.bots.ai_crawlers} set={(v) => put({ bots: { ...p.bots, ai_crawlers: v as S['BotAction'] } })} opts={BOT_ACTION} />
              <Select label="Bot SEO và sao chép nội dung" hint="AhrefsBot, SemrushBot, MJ12bot, HTTrack và các bot tương tự" value={p.bots.scrapers} set={(v) => put({ bots: { ...p.bots, scrapers: v as S['BotAction'] } })} opts={BOT_ACTION} />
            </div>
            <Switch label="Xác minh bot tìm kiếm" hint="Googlebot, Bingbot, Applebot, YandexBot và Baiduspider thật được miễn bước kiểm tra trình duyệt; bot giả danh bị chặn." on={p.bots.verify_search_bots} set={(v) => put({ bots: { ...p.bots, verify_search_bots: v } })} />
            <Switch label="Chặn IP trong nguồn dữ liệu xấu" hint="Danh sách do quản trị nền tảng chọn và tự cập nhật. IP trong danh sách cho phép của bạn vẫn được vào." on={p.threat_intel} set={(v) => put({ threat_intel: v })} />
          </div>
        </Card>
        <Card title="Ngoại lệ báo nhầm" sub="Tạo từ chi tiết sự kiện. Bấm lưu sau khi xoá.">
          {!p.exclusions.length ? <p className="muted">Chưa có ngoại lệ nào.</p> : (
            <Table<S['Exclusion'] & { id: number }> rows={p.exclusions.map((e, id) => ({ ...e, id }))} cols={[
              { h: 'Đường dẫn', c: (e) => <><code>{e.path}</code>{e.note && <small>{e.note}</small>}</> },
              { h: 'Bỏ qua', c: (e) => (e.category ? CATEGORY[e.category] ?? e.category : 'Mọi loại tấn công') },
              { h: 'Vị trí', c: (e) => (e.location ? <code>{e.location}</code> : 'Mọi vị trí') },
              ...(w ? [{ h: 'Thao tác', act: true, c: (e: { id: number }) => <Btn small kind="quiet" onClick={() => put({ exclusions: p.exclusions.filter((_, i) => i !== e.id) })}>Xoá</Btn> }] : []),
            ]} />
          )}
        </Card>
        <Card title="Quốc gia">
          <div className="cols">
            <Select label="Lọc theo quốc gia" value={p.geo.mode} set={(v) => put({ geo: { ...p.geo, mode: v as S['GeoMode'] } })} opts={[['off', 'Không lọc'], ['deny', 'Chặn các nước trong danh sách'], ['allow', 'Chỉ cho phép các nước trong danh sách']]} />
            {p.geo.mode !== 'off' && <Text label="Mã quốc gia" hint="Mã 2 chữ cái, ví dụ VN, SG, US" value={countries} set={setCountries} />}
          </div>
        </Card>
        <Card title="HTTPS và tiêu đề phản hồi">
          <div className="form">
            <Switch label="Chuyển mọi truy cập sang HTTPS" hint="Chỉ bật khi tên miền đã có chứng chỉ." on={p.force_https} set={(v) => put({ force_https: v })} />
            <Switch label="Bật HSTS" hint="Trình duyệt ghi nhớ và luôn dùng HTTPS. Khó hoàn tác nếu sau này bỏ HTTPS." on={p.hsts} set={(v) => put({ hsts: v })} />
            <Switch label="Thêm tiêu đề bảo mật, ẩn thông tin máy chủ" on={p.harden_headers} set={(v) => put({ harden_headers: v })} />
          </div>
        </Card>
        <Card title="Nâng cao">
          <div className="form">
            <div className="cols">
              <Num label="Kích thước nội dung tối đa (MB)" min={0.001} max={100} step="any" value={mb} set={setMb} />
              <Text label="Header chứa IP thật" hint="Chỉ điền khi phía trước còn CDN, ví dụ CF-Connecting-IP" value={p.real_ip.header ?? ''} set={(v) => put({ real_ip: { ...p.real_ip, header: v } })} />
            </div>
            {p.real_ip.header && <Area label="Dải IP của CDN được tin cậy" hint="Mỗi dòng một dải CIDR. Header chỉ được dùng khi kết nối đến từ các dải này." required value={proxies} set={setProxies} />}
            <Switch label="Cho qua luồng gRPC không kiểm tra nội dung" on={p.grpc_passthrough} set={(v) => put({ grpc_passthrough: v })} />
          </div>
        </Card>
      </fieldset>
    </Form>
  )
}

function Notices({ s }: { s: Site }) {
  const can = useCan()
  const [m, setM] = useState(s.policy.maintenance)
  const [b, setB] = useState(s.policy.block_page)
  const save = usePatch(s, 'Đã lưu. Gateway áp dụng trong vài giây')
  return (
    <Form submit="Lưu nội dung" busy={save.isPending} error={save.error} onSubmit={() => save.mutate({ policy: { ...s.policy, maintenance: m, block_page: b } } as S['EditSite'])}>
      <fieldset disabled={!can('sites.write')} className="stack">
        <Card title="Bảo trì">
          <div className="form">
            <Switch label="Bật trang bảo trì" hint="Mọi khách thấy trang bảo trì (mã 503), trừ IP trong danh sách cho phép. Dùng khi nâng cấp máy chủ gốc." on={m.enabled} set={(enabled) => setM({ ...m, enabled })} />
            <Area label="Lời nhắn" hint="Bỏ trống để dùng nội dung mặc định" maxLength={1000} value={m.message} set={(message) => setM({ ...m, message })} />
          </div>
        </Card>
        <Card title="Trang chặn" sub="Nội dung khách thấy khi request bị chặn. Mã sự kiện luôn được hiển thị.">
          <div className="form">
            <Text label="Tiêu đề" placeholder="Yêu cầu đã bị chặn" maxLength={120} value={b.title} set={(title) => setB({ ...b, title })} />
            <Area label="Nội dung" maxLength={1000} value={b.message} set={(message) => setB({ ...b, message })} />
            <Text label="Liên hệ hỗ trợ" placeholder="hotro@example.vn, 1900 0000" maxLength={200} value={b.contact} set={(contact) => setB({ ...b, contact })} />
          </div>
        </Card>
      </fieldset>
    </Form>
  )
}

function Origin({ s }: { s: Site }) {
  const can = useCan()
  const [ups, setUps] = useState(s.upstreams)
  const [lb, setLb] = useState<string>(s.lb)
  const save = usePatch(s, 'Đã lưu máy chủ gốc')
  return (
    <Card>
      {can('sites.write') ? (
        <Form submit="Lưu máy chủ gốc" busy={save.isPending} error={save.error} onSubmit={() => save.mutate({ upstreams: ups, lb: lb as S['LbAlgorithm'] })}>
          <Upstreams value={ups} set={setUps} />
          {ups.length > 1 && <Select label="Chia tải" value={lb} set={setLb} opts={[['round_robin', 'Lần lượt từng máy chủ'], ['ip_hash', 'Cùng một IP luôn vào cùng một máy chủ']]} hint="Máy chủ không kết nối được sẽ tạm bị bỏ qua." />}
          <p className="note">Nên chặn truy cập trực tiếp vào máy chủ gốc, chỉ cho phép IP của gateway, để kẻ tấn công không đi vòng qua WAF.</p>
        </Form>
      ) : <ul>{s.upstreams.map((u) => <li key={u.host + u.port}><code>{u.tls ? 'https' : 'http'}://{u.host}:{u.port}</code></li>)}</ul>}
    </Card>
  )
}

const METHODS: Opt[] = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].map((m) => [m, m])
const L_ACT: Opt[] = [['block', 'Trả lỗi 429'], ['challenge', 'Thử thách trình duyệt'], ['ban', 'Cấm IP tạm thời']]

function LimitForm({ s, l, close }: { s: Site; l?: S['Limit']; close: () => void }) {
  const [v, set] = useState({ name: l?.name ?? '', enabled: l?.enabled ?? true, path_prefix: l?.path_prefix ?? '/', methods: l?.methods ?? [], requests: l?.requests ?? 60, window_secs: l?.window_secs ?? 60, action: l?.action ?? 'block', ban_secs: l?.ban_secs ?? 600 } as Required<S['LimitInput']>)
  const put = (o: Partial<typeof v>) => set({ ...v, ...o })
  const save = useSave(() => api(l ? 'PUT' : 'POST', `/sites/${s.id}/rate-limits${l ? '/' + l.id : ''}`, v), 'Đã lưu giới hạn', close)
  return (
    <Dialog title={l ? 'Sửa giới hạn' : 'Thêm giới hạn tần suất'} close={close}>
      <Form submit="Lưu giới hạn" close={close} busy={save.isPending} error={save.error} onSubmit={() => save.mutate()}>
        <Text label="Tên" placeholder="Trang đăng nhập" required value={v.name} set={(name) => put({ name })} />
        <Text label="Đường dẫn bắt đầu bằng" required value={v.path_prefix} set={(path_prefix) => put({ path_prefix })} />
        <Checks label="Phương thức" hint="Không chọn nghĩa là áp dụng cho mọi phương thức" opts={METHODS} value={v.methods} set={(methods) => put({ methods })} />
        <div className="cols">
          <Num label="Số request tối đa" min={1} value={v.requests} set={(requests) => put({ requests })} />
          <Num label="Trong bao nhiêu giây" min={1} max={3600} value={v.window_secs} set={(window_secs) => put({ window_secs })} />
        </div>
        <Select label="Khi vượt giới hạn" value={v.action} set={(a) => put({ action: a as S['LimitAction'] })} opts={L_ACT} />
        {v.action === 'ban' && <Num label="Thời gian cấm (giây)" min={1} value={v.ban_secs} set={(ban_secs) => put({ ban_secs })} />}
        <Switch label="Đang bật" on={v.enabled} set={(enabled) => put({ enabled })} />
      </Form>
    </Dialog>
  )
}

function Limits({ s }: { s: Site }) {
  const can = useCan()
  const q = useGet<S['Limit'][]>(`/sites/${s.id}/rate-limits`)
  const [edit, setEdit] = useState<S['Limit'] | 'new' | null>(null)
  const del = useSave((id: string) => api('DELETE', `/sites/${s.id}/rate-limits/${id}`), 'Đã xoá giới hạn')
  const w = can('rules.write')
  return (
    <>
      <Card flush title="Giới hạn theo IP" sub="Mỗi gateway đếm riêng, nên khi có nhiều gateway thì tổng thực tế có thể cao hơn." actions={w && <Btn kind="main" onClick={() => setEdit('new')}>Thêm giới hạn</Btn>}>
        <ErrorNote error={q.error} />
        {!q.data ? !q.error && <Loading /> : !q.data.length ? <Empty title="Chưa có giới hạn nào">Nên giới hạn trang đăng nhập và các API tốn tài nguyên.</Empty> : (
          <Table<S['Limit']> rows={q.data} cols={[
            { h: 'Tên', c: (l) => <>{l.name}{!l.enabled && <small>Đang tắt</small>}</> },
            { h: 'Phạm vi', c: (l) => <><code>{l.path_prefix}</code><small>{l.methods.join(', ') || 'Mọi phương thức'}</small></> },
            { h: 'Ngưỡng', c: (l) => `${num(l.requests)} request trong ${num(l.window_secs)} giây` },
            { h: 'Khi vượt', c: (l) => L_ACT.find((a) => a[0] === l.action)?.[1] },
            ...(w ? [{ h: 'Thao tác', act: true, c: (l: S['Limit']) => <><Btn small kind="quiet" onClick={() => setEdit(l)}>Sửa</Btn><Confirm label="Xoá" title={`Xoá giới hạn ${l.name}?`} body="Giới hạn ngừng có hiệu lực ngay." action="Xoá giới hạn" run={() => del.mutateAsync(l.id)} busy={del.isPending} error={del.error} /></> }] : []),
          ]} />
        )}
      </Card>
      {edit && <LimitForm s={s} l={edit === 'new' ? undefined : edit} close={() => setEdit(null)} />}
    </>
  )
}

function Settings({ s }: { s: Site }) {
  const go = useNavigate()
  const [name, setName] = useState(s.name)
  const [enabled, setEnabled] = useState(s.enabled)
  const save = usePatch(s, 'Đã lưu cài đặt')
  const del = useSave(() => api('DELETE', `/sites/${s.id}`), `Đã xoá ${s.name}`, () => go('/website'))
  return (
    <div className="stack">
      <Card>
        <Form submit="Lưu cài đặt" busy={save.isPending} error={save.error} onSubmit={() => save.mutate({ name, enabled })}>
          <Text label="Tên gọi" required value={name} set={setName} />
          <Switch label="Phục vụ website này" hint="Khi tắt, gateway không còn nhận request cho các tên miền của website." on={enabled} set={setEnabled} />
        </Form>
      </Card>
      <Card title="Xoá website" sub={`Cập nhật lần cuối ${ago(s.updated_at)}`}>
        <div className="row">
          <Confirm small={false} label="Xoá website này" title={`Xoá ${s.name}?`} body="Toàn bộ tên miền, quy tắc riêng, sự kiện và thống kê của website sẽ bị xoá vĩnh viễn. Khách truy cập sẽ gặp lỗi nếu DNS vẫn trỏ về gateway." action="Xoá vĩnh viễn" run={() => del.mutateAsync()} busy={del.isPending} error={del.error} />
        </div>
      </Card>
    </div>
  )
}
