import { useState } from 'react'
import { api, qs, useGet, useSave, type Page, type S } from '../api'
import { OrgFilter, OrgPick, useCan, useFilter, useMe, useMeta } from '../me'
import { ago, Badge, Btn, Card, Checks, Confirm, Dialog, Empty, ErrorNote, Form, Head, Loading, Pager, Secret, Select, Switch, Table, Text, time, toIso, type Opt } from '../ui'

type User = S['User']
type Role = S['Role']

function UserForm({ u, org0, close, linked }: { u?: User; org0?: string; close: () => void; linked: (url: string) => void }) {
  const me = useMe()
  const [org, setOrg] = useState(u?.org_id ?? org0 ?? me.org_id)
  const roles = useGet<Role[]>('/roles?org_id=' + org).data ?? []
  const [role, setRole] = useState(u?.role_id ?? '')
  const [name, setName] = useState(u?.name ?? '')
  const [email, setEmail] = useState('')
  const [active, setActive] = useState(u?.status !== 'disabled')
  const [reset, setReset] = useState(false)
  const self = u?.id === me.id
  // Chỉ gợi ý các vai trò mà người dùng được phép trao.
  const usable = roles.filter((r) => org !== me.org_id || r.permissions.every((p) => me.permissions.includes(p)) || r.id === u?.role_id)
  const chosen = usable.some((r) => r.id === role) ? role : usable[0]?.id ?? ''
  const save = useSave(async () => {
    if (u) return void (await api('PATCH', '/users/' + u.id, self ? { name } : { name, role_id: chosen !== u.role_id ? chosen : null, status: active ? 'active' : 'disabled', reset_totp: reset }))
    linked((await api<S['ActivationLink']>('POST', '/users', { org_id: org, role_id: chosen, email, name })).url)
  }, u ? 'Đã lưu' : 'Đã tạo người dùng', close)
  return (
    <Dialog title={u ? `Sửa ${u.email}` : 'Thêm người dùng'} close={close}>
      <Form submit={u ? 'Lưu thay đổi' : 'Tạo người dùng'} busy={save.isPending} error={save.error} close={close} onSubmit={() => save.mutate()}>
        {!u && <OrgPick value={org} set={(o) => { setOrg(o); setRole('') }} label="Thuộc tổ chức" />}
        <Text label="Họ tên" required value={name} set={setName} />
        {!u && <Text label="Email" type="email" required value={email} set={setEmail} />}
        {!self && <Select label="Vai trò" value={chosen} set={setRole} opts={usable.map((r) => [r.id, r.name])} hint={usable.find((r) => r.id === chosen)?.description} />}
        {u && !self && <Switch label="Cho phép đăng nhập" on={active} set={setActive} />}
        {u && !self && u.totp_enabled && <Switch label="Gỡ xác thực hai bước" hint="Dùng khi người dùng mất thiết bị. Hãy xác nhận danh tính của họ trước." on={reset} set={setReset} />}
      </Form>
    </Dialog>
  )
}

export function Users() {
  const f = useFilter()
  const can = useCan()
  const me = useMe()
  const [text, setText] = useState(f.get('q'))
  const [edit, setEdit] = useState<User | null>(null)
  const [link, setLink] = useState('')
  const q = useGet<Page<User>>('/users' + qs({ org_id: f.get('org'), q: f.get('q'), page: f.page }))
  const del = useSave((id: string) => api('DELETE', '/users/' + id), 'Đã xoá người dùng')
  const reset = useSave((id: string) => api<S['ActivationLink']>('POST', `/users/${id}/reset-link`), undefined, (r) => setLink(r.url))
  const w = can('users.write')
  const make = f.get('tao')
  return (
    <>
      <Head title="Người dùng">{w && <Btn kind="main" onClick={() => f.put({ tao: me.org_id })}>Thêm người dùng</Btn>}</Head>
      <form className="filters" onSubmit={(e) => { e.preventDefault(); f.put({ q: text.trim() }) }}>
        <OrgFilter value={f.get('org')} set={(org) => f.put({ org })} />
        <input aria-label="Tên hoặc email" placeholder="Tên hoặc email" value={text} onChange={(e) => setText(e.target.value)} />
        <Btn submit>Tìm</Btn>
      </form>
      <ErrorNote error={q.error ?? reset.error} />
      {!q.data ? !q.error && <Loading /> : (
        <Card flush>
          {!q.data.data.length ? <Empty title="Không có người dùng nào khớp" /> : (
            <Table<User> rows={q.data.data} cols={[
              { h: 'Người dùng', c: (u) => <>{u.name}<small>{u.email}</small></> },
              ...(me.org_kind === 'client' ? [] : [{ h: 'Tổ chức', c: (u: User) => u.org_name }]),
              { h: 'Vai trò', c: (u) => u.role_name },
              { h: 'Trạng thái', c: (u) => <>{u.status !== 'active' ? <Badge>Đã khoá</Badge> : u.activated ? <Badge tone="good">Hoạt động</Badge> : <Badge tone="warn">Chưa đặt mật khẩu</Badge>}<small>{u.totp_enabled ? 'Có xác thực hai bước' : 'Chưa bật xác thực hai bước'}</small></> },
              { h: 'Đăng nhập gần nhất', c: (u) => ago(u.last_login_at) },
              ...(w ? [{ h: 'Thao tác', act: true, c: (u: User) => <>
                <Btn small kind="quiet" onClick={() => setEdit(u)}>Sửa</Btn>
                <Btn small kind="quiet" disabled={reset.isPending} onClick={() => reset.mutate(u.id)}>Liên kết đặt mật khẩu</Btn>
                {u.id !== me.id && <Confirm label="Xoá" title={`Xoá ${u.email}?`} body="Phiên đăng nhập và khoá API của người này ngừng hoạt động ngay." action="Xoá người dùng" run={() => del.mutateAsync(u.id)} busy={del.isPending} error={del.error} />}
              </> }] : []),
            ]} />
          )}
        </Card>
      )}
      {q.data && <Pager page={q.data.page} per={q.data.per_page} total={q.data.total} go={(p) => f.put({ page: String(p) })} />}
      {w && (edit || make) && <UserForm key={edit?.id ?? make} u={edit ?? undefined} org0={make || undefined} close={() => { setEdit(null); f.put({ tao: '' }) }} linked={setLink} />}
      {link && <Secret title="Liên kết đặt mật khẩu" note="Gửi liên kết này cho người dùng qua kênh an toàn. Liên kết dùng một lần, hết hạn sau 48 giờ và không hiển thị lại." value={link} close={() => setLink('')} />}
    </>
  )
}

function usePermOpts(): Opt[] {
  const me = useMe()
  return (useMeta()?.permissions ?? []).filter((p) => me.permissions.includes(p.key)).map((p) => [p.key, p.label])
}

function RoleForm({ r, close }: { r?: Role; close: () => void }) {
  const opts = usePermOpts()
  const [name, setName] = useState(r?.name ?? '')
  const [description, setDesc] = useState(r?.description ?? '')
  const [permissions, setPerms] = useState<string[]>(r?.permissions ?? [])
  const save = useSave(() => api(r?.org_id ? 'PUT' : 'POST', '/roles' + (r?.org_id ? '/' + r.id : ''), { name, description, permissions }), 'Đã lưu vai trò', close)
  return (
    <Dialog wide title={r?.org_id ? `Sửa vai trò ${r.name}` : 'Tạo vai trò'} close={close}>
      <Form submit="Lưu vai trò" busy={save.isPending} error={save.error} close={close} onSubmit={() => save.mutate()}>
        <Text label="Tên vai trò" required value={name} set={setName} />
        <Text label="Mô tả" value={description} set={setDesc} />
        <Checks label="Quyền" hint="Bạn chỉ trao được những quyền mình đang có." opts={opts} value={permissions} set={setPerms} />
      </Form>
    </Dialog>
  )
}

export function Roles() {
  const can = useCan()
  const meta = useMeta()
  const [edit, setEdit] = useState<Role | 'new' | null>(null)
  const q = useGet<Role[]>('/roles')
  const del = useSave((id: string) => api('DELETE', '/roles/' + id), 'Đã xoá vai trò')
  const w = can('users.write')
  const label = (k: string) => meta?.permissions.find((p) => p.key === k)?.label ?? k
  return (
    <>
      <Head title="Vai trò" sub="Vai trò có sẵn không sửa được. Hãy tạo vai trò riêng khi cần phân quyền chi tiết hơn.">{w && <Btn kind="main" onClick={() => setEdit('new')}>Tạo vai trò</Btn>}</Head>
      <ErrorNote error={q.error} />
      {!q.data ? !q.error && <Loading /> : (
        <Card flush>
          <Table<Role> rows={q.data} cols={[
            { h: 'Vai trò', c: (r) => <>{r.name}<small>{r.description}</small></> },
            { h: 'Loại', c: (r) => (r.org_id ? 'Riêng' : 'Có sẵn') },
            { h: 'Quyền', c: (r) => <details><summary>{r.permissions.length} quyền</summary>{r.permissions.map((p) => <small key={p}>{label(p)}</small>)}</details> },
            { h: 'Người dùng', num: true, c: (r) => r.user_count },
            ...(w ? [{ h: 'Thao tác', act: true, c: (r: Role) => r.org_id && <><Btn small kind="quiet" onClick={() => setEdit(r)}>Sửa</Btn>{r.user_count === 0 && <Confirm label="Xoá" title={`Xoá vai trò ${r.name}?`} body="Chưa có người dùng nào giữ vai trò này." action="Xoá vai trò" run={() => del.mutateAsync(r.id)} busy={del.isPending} error={del.error} />}</> }] : []),
          ]} />
        </Card>
      )}
      {edit && <RoleForm r={edit === 'new' ? undefined : edit} close={() => setEdit(null)} />}
    </>
  )
}

function KeyForm({ close, made }: { close: () => void; made: (k: string) => void }) {
  const opts = usePermOpts()
  const [name, setName] = useState('')
  const [permissions, setPerms] = useState<string[]>([])
  const [exp, setExp] = useState('')
  const save = useSave(() => api<S['NewKeyResult']>('POST', '/api-keys', { name, permissions, expires_at: toIso(exp) }), undefined, (r) => { made(r.key); close() })
  return (
    <Dialog wide title="Tạo khoá API" close={close}>
      <Form submit="Tạo khoá" busy={save.isPending} error={save.error} close={close} onSubmit={() => save.mutate()}>
        <Text label="Tên" placeholder="Hệ thống billing" required value={name} set={setName} />
        <Text label="Hết hạn" hint="Bỏ trống nếu không hết hạn" type="datetime-local" value={exp} set={setExp} />
        <Checks label="Quyền" hint="Nên chọn ít quyền nhất có thể." opts={opts} value={permissions} set={setPerms} />
      </Form>
    </Dialog>
  )
}

export function Keys() {
  const [add, setAdd] = useState(false)
  const [key, setKey] = useState('')
  const q = useGet<S['ApiKey'][]>('/api-keys')
  const del = useSave((id: string) => api('DELETE', '/api-keys/' + id), 'Đã thu hồi khoá')
  return (
    <>
      <Head title="Khoá API" sub={<>Gửi khoá trong header <code>Authorization: Bearer</code>. Xem <a href="/docs/" target="_blank" rel="noreferrer">tài liệu API</a>.</>}><Btn kind="main" onClick={() => setAdd(true)}>Tạo khoá</Btn></Head>
      <ErrorNote error={q.error} />
      {!q.data ? !q.error && <Loading /> : (
        <Card flush>
          {!q.data.length ? <Empty title="Bạn chưa có khoá API">Tạo khoá để hệ thống khác gọi API thay bạn, với đúng những quyền bạn chọn.</Empty> : (
            <Table<S['ApiKey']> rows={q.data} cols={[
              { h: 'Tên', c: (k) => <>{k.name}<small><code>{k.prefix}…</code></small></> },
              { h: 'Quyền', c: (k) => <code>{k.permissions.join(', ')}</code> },
              { h: 'Dùng gần nhất', c: (k) => ago(k.last_used_at) },
              { h: 'Hết hạn', c: (k) => (k.expires_at ? time(k.expires_at) : 'Không') },
              { h: 'Thao tác', act: true, c: (k) => <Confirm label="Thu hồi" title={`Thu hồi khoá ${k.name}?`} body="Hệ thống đang dùng khoá này sẽ mất quyền truy cập ngay." action="Thu hồi khoá" run={() => del.mutateAsync(k.id)} busy={del.isPending} error={del.error} /> },
            ]} />
          )}
        </Card>
      )}
      {add && <KeyForm close={() => setAdd(false)} made={setKey} />}
      {key && <Secret title="Khoá API mới" note="Hãy lưu khoá vào nơi an toàn. Khoá không hiển thị lại." value={key} close={() => setKey('')} />}
    </>
  )
}
