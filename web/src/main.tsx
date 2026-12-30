import '@fontsource/be-vietnam-pro/400.css'
import '@fontsource/be-vietnam-pro/500.css'
import '@fontsource/be-vietnam-pro/600.css'
import './styles.css'
import { QueryClient, QueryClientProvider, useQueryClient } from '@tanstack/react-query'
import { StrictMode, useEffect, useState, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Link, Navigate, NavLink, Route, Routes, useLocation } from 'react-router'
import { api, ApiError, useGet, type S } from './api'
import { Brand, MeCtx } from './me'
import { native } from './native'
import { Activate, Login, Server } from './pages/login'
import Overview from './pages/overview'
import Events from './pages/events'
import { SitePage, Sites } from './pages/sites'
import { Certs, Inspect, Ips, Rules } from './pages/protect'
import { Orgs, Plans } from './pages/business'
import { Keys, Roles, Users } from './pages/access'
import { Audit, Branding, Feeds, Nodes, Webhooks } from './pages/ops'
import Profile from './pages/profile'
import Usage from './pages/usage'
import { useAttackNotice } from './notify'
import { Btn, ErrorNote, Head, Loading, toast, Toasts } from './ui'

const client = new QueryClient({
  defaultOptions: {
    queries: { staleTime: 10_000, retry: (n, e) => n < 2 && !(e instanceof ApiError && e.status >= 400 && e.status < 500) },
    mutations: { onError: (e) => { if (e instanceof ApiError && e.status === 0) toast(e.message, true) } },
  },
})

/** [đường dẫn, nhãn, quyền cần có, trang, điều kiện loại tổ chức] */
type Item = [path: string, label: string, perm: string, el: ReactNode, kinds?: string[]]
const NAV: [string, Item[]][] = [
  ['Giám sát', [
    ['/', 'Tổng quan', 'events.read', <Overview />],
    ['/su-kien', 'Sự kiện', 'events.read', <Events />],
  ]],
  ['Bảo vệ', [
    ['/website', 'Website', 'sites.read', <Sites />],
    ['/quy-tac', 'Quy tắc', 'rules.read', <Rules />],
    ['/danh-sach-ip', 'Danh sách IP', 'rules.read', <Ips />],
    ['/chung-chi', 'Chứng chỉ', 'sites.read', <Certs />],
    ['/thu-request', 'Thử request', 'rules.read', <Inspect />],
  ]],
  ['Kinh doanh', [
    ['/dai-ly', 'Đại lý', 'orgs.read', <Orgs key="r" kind="reseller" />, ['platform']],
    ['/khach-hang', 'Khách hàng', 'orgs.read', <Orgs key="c" kind="client" />],
    ['/goi-dich-vu', 'Gói dịch vụ', 'plans.read', <Plans />],
    ['/muc-su-dung', 'Mức sử dụng', 'orgs.read', <Usage />, ['platform', 'reseller']],
  ]],
  ['Tổ chức', [
    ['/muc-su-dung', 'Mức sử dụng', 'events.read', <Usage />, ['client']],
    ['/nguoi-dung', 'Người dùng', 'users.read', <Users />],
    ['/vai-tro', 'Vai trò', 'users.read', <Roles />],
    ['/khoa-api', 'Khoá API', 'apikeys.write', <Keys />],
    ['/canh-bao', 'Kênh cảnh báo', 'webhooks.write', <Webhooks />],
    ['/nhat-ky', 'Nhật ký hoạt động', 'audit.read', <Audit />],
    ['/thuong-hieu', 'Thương hiệu', 'branding.write', <Branding />, ['reseller']],
  ]],
  ['Hệ thống', [
    ['/gateway', 'Gateway', 'nodes.read', <Nodes />],
    ['/nguon-ip', 'Nguồn IP xấu', 'nodes.read', <Feeds />],
  ]],
]

function Shell({ me, b }: { me: S['Me']; b?: S['Branding'] }) {
  const qc = useQueryClient()
  const loc = useLocation()
  const [open, setOpen] = useState(false)
  useEffect(() => setOpen(false), [loc.pathname])
  useAttackNotice(me.permissions.includes('events.read'))
  const show = (i: Item) => me.permissions.includes(i[2]) && (!i[4] || i[4].includes(me.org_kind))
  const items = NAV.flatMap(([, l]) => l).filter(show)
  const logout = async () => {
    try {
      await api('POST', '/auth/logout')
      qc.clear()
      location.assign('/')
    } catch (e) {
      toast((e as Error).message, true)
    }
  }
  return (
    <div className="shell">
      <div className="menu">
        {b?.name ?? 'HiTechCloud WAF'}
        <button type="button" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? 'Đóng' : 'Menu'}</button>
      </div>
      <div className={'side' + (open ? ' open' : '')}>
        <Brand b={b} />
        <nav aria-label="Điều hướng chính">
          {NAV.map(([g, l]) => {
            const v = l.filter(show)
            return v.length > 0 && (
              <div key={g}>
                <h4>{g}</h4>
                {v.map(([p, label]) => <NavLink key={p} to={p} end={p === '/'}>{label}</NavLink>)}
              </div>
            )
          })}
        </nav>
        <div className="who">
          <Link to="/tai-khoan">{me.name}</Link>
          <small>{me.role}, {me.org_name}</small>
          {b?.support_email && <small>Hỗ trợ: <a href={`mailto:${b.support_email}`}>{b.support_email}</a></small>}
          <button type="button" onClick={() => void logout()}>Đăng xuất</button>
        </div>
      </div>
      <main>
        <Routes>
          {items.map(([p, , , el]) => <Route key={p} path={p} element={el} />)}
          {me.permissions.includes('sites.read') && <Route path="/website/:id/:tab?" element={<SitePage />} />}
          <Route path="/tai-khoan" element={<Profile />} />
          {!items.some((i) => i[0] === '/') && <Route path="/" element={<Navigate to={items[0]?.[0] ?? '/tai-khoan'} replace />} />}
          <Route path="*" element={<><Head title="Không có trang này" /><p className="muted">Đường dẫn sai hoặc vai trò của bạn không được xem trang này. <Link to="/">Về trang đầu</Link></p></>} />
        </Routes>
      </main>
    </div>
  )
}

/** Trong ứng dụng, hỏi địa chỉ máy chủ trước khi vào màn hình đăng nhập. */
function App() {
  const [server, set] = useState<string | null | undefined>(native ? undefined : '')
  useEffect(() => {
    if (native) void native('server', {}).then(set, () => set(null))
  }, [])
  if (server === undefined) return <Loading />
  if (server === null) return <Server done={set} />
  const change = native ? () => void native!('forget', {}).then(() => { client.clear(); set(null) }) : undefined
  return <Root server={server} change={change} />
}

function Root({ server, change }: { server: string; change?: () => void }) {
  const loc = useLocation()
  const branding = useGet<S['Branding']>('/branding')
  const b = branding.data
  const q = useGet<S['Me']>(loc.pathname === '/activate' ? null : '/auth/me')
  useEffect(() => {
    if (b?.name) document.title = b.name
    if (b?.color) {
      // Chọn chữ trắng hay đen theo độ sáng của màu thương hiệu.
      const [r, g, u] = [1, 3, 5].map((i) => parseInt(b.color.slice(i, i + 2), 16))
      const s = document.documentElement.style
      s.setProperty('--accent', b.color)
      s.setProperty('--accent-ink', r * 0.299 + g * 0.587 + u * 0.114 > 150 ? '#10201f' : '#fff')
    }
  }, [b])
  if (loc.pathname === '/activate') return <Activate b={b} />
  if (q.error?.status === 401) return <Login b={b} server={server} change={change} />
  if (q.error) return <div className="gate"><div><Brand b={b} /><ErrorNote error={q.error} /><div className="row"><Btn kind="main" busy={q.isFetching} onClick={() => void q.refetch()}>Thử lại</Btn>{change && <Btn onClick={change}>Đổi máy chủ</Btn>}</div></div></div>
  if (!q.data) return <Loading />
  return <MeCtx.Provider value={q.data}><Shell me={q.data} b={b} /></MeCtx.Provider>
}

// Phiên hết hạn ở bất kỳ đâu thì quay về màn hình đăng nhập.
client.getQueryCache().subscribe((e) => {
  const err = e.type === 'updated' && e.action.type === 'error' ? e.action.error : null
  if (err instanceof ApiError && err.status === 401 && e.query.queryKey[0] !== '/auth/me') void client.refetchQueries({ queryKey: ['/auth/me'] })
})

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={client}>
      <BrowserRouter><App /></BrowserRouter>
      <Toasts />
    </QueryClientProvider>
  </StrictMode>,
)
