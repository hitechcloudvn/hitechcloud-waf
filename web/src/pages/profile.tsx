import { QRCodeSVG } from 'qrcode.react'
import { useState } from 'react'
import { api, useGet, useSave, type S } from '../api'
import { useMe } from '../me'
import { native } from '../native'
import { useNotifySetting } from '../notify'
import { ago, Badge, Btn, Card, Copy, Dialog, ErrorNote, Form, Head, Loading, Table, Text, Switch, toast } from '../ui'

function Password() {
  const [cur, setCur] = useState('')
  const [next, setNext] = useState('')
  const save = useSave(() => api('POST', '/auth/password', { current_password: cur, new_password: next }), 'Đã đổi mật khẩu, các phiên khác đã bị đăng xuất', () => { setCur(''); setNext('') })
  return (
    <Card title="Mật khẩu">
      <Form submit="Đổi mật khẩu" busy={save.isPending} error={save.error} onSubmit={() => save.mutate()}>
        <Text label="Mật khẩu hiện tại" type="password" autoComplete="current-password" required value={cur} set={setCur} />
        <Text label="Mật khẩu mới" hint="Ít nhất 12 ký tự" type="password" autoComplete="new-password" minLength={12} required value={next} set={setNext} />
      </Form>
    </Card>
  )
}

function Totp() {
  const me = useMe()
  const [code, setCode] = useState('')
  const [pass, setPass] = useState('')
  const [off, setOff] = useState(false)
  const setup = useSave(() => api<S['TotpSetup']>('POST', '/auth/totp/setup'))
  const enable = useSave(() => api('POST', '/auth/totp/enable', { code }), 'Đã bật xác thực hai bước', () => { setup.reset(); setCode('') })
  const disable = useSave(() => api('POST', '/auth/totp/disable', { password: pass }), 'Đã tắt xác thực hai bước', () => { setOff(false); setPass('') })
  return (
    <Card title="Xác thực hai bước" actions={me.totp_enabled ? <Badge tone="good">Đang bật</Badge> : <Badge tone="warn">Chưa bật</Badge>}>
      {me.totp_enabled ? <Btn onClick={() => setOff(true)}>Tắt xác thực hai bước</Btn> : !setup.data ? (
        <div className="form">
          <p>Khi đăng nhập, bạn sẽ nhập thêm mã 6 số từ ứng dụng như Google Authenticator. Nên bật cho mọi tài khoản quản trị.</p>
          <ErrorNote error={setup.error} />
          <div><Btn kind="main" busy={setup.isPending} onClick={() => setup.mutate()}>Bật xác thực hai bước</Btn></div>
        </div>
      ) : (
        <Form submit="Xác nhận" busy={enable.isPending} error={enable.error} onSubmit={() => enable.mutate()}>
          <p>Quét mã bằng ứng dụng xác thực, hoặc nhập khoá bằng tay.</p>
          <div style={{ background: '#fff', padding: 12, width: 'fit-content', borderRadius: 8 }}><QRCodeSVG value={setup.data.otpauth_url} size={168} title="Mã QR thiết lập xác thực hai bước" /></div>
          <Copy value={setup.data.secret} />
          <Text label="Mã 6 số đang hiển thị" inputMode="numeric" autoComplete="one-time-code" required value={code} set={setCode} />
        </Form>
      )}
      {off && <Dialog title="Tắt xác thực hai bước?" close={() => setOff(false)}>
        <Form danger submit="Tắt xác thực" busy={disable.isPending} error={disable.error} close={() => setOff(false)} onSubmit={() => disable.mutate()}>
          <Text label="Mật khẩu của bạn" type="password" autoComplete="current-password" required value={pass} set={setPass} />
        </Form>
      </Dialog>}
    </Card>
  )
}

function Notice() {
  const [on, set] = useNotifySetting()
  const change = (v: boolean) => void set(v).catch((e: unknown) => toast(typeof e === 'string' ? e : 'Thiết bị không cho phép thông báo', true))
  return <Card title="Thông báo trên thiết bị này"><Switch label="Báo khi có tấn công bị chặn" hint="Hoạt động khi ứng dụng đang chạy. Để nhận cảnh báo mọi lúc, hãy thêm kênh Telegram hoặc email." on={on} set={change} /></Card>
}

export default function Profile() {
  const me = useMe()
  const q = useGet<S['SessionInfo'][]>('/auth/sessions')
  const del = useSave((id: string) => api('DELETE', '/auth/sessions/' + id), 'Đã đăng xuất phiên')
  return (
    <>
      <Head title={me.name} sub={`${me.email}, ${me.role} tại ${me.org_name}`} />
      <div className="two"><Password /><Totp />{native && <Notice />}</div>
      <Card flush title="Phiên đăng nhập">
        <ErrorNote error={q.error ?? del.error} />
        {!q.data ? !q.error && <Loading /> : <Table<S['SessionInfo']> rows={q.data} cols={[
          { h: 'Thiết bị', c: (s) => <>{s.user_agent || 'Không rõ'}{s.current && <small>Phiên này</small>}</> },
          { h: 'IP', c: (s) => <code>{s.ip}</code> },
          { h: 'Hoạt động', c: (s) => ago(s.last_seen_at) },
          { h: 'Thao tác', act: true, c: (s) => !s.current && <Btn small kind="quiet" disabled={del.isPending} onClick={() => del.mutate(s.id)}>Đăng xuất</Btn> },
        ]} />}
      </Card>
    </>
  )
}
