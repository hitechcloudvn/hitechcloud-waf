import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { api, useSave, type S } from '../api'
import { Brand } from '../me'
import { native } from '../native'
import { Btn, Card, Form, Text, toast } from '../ui'

/** Chỉ dùng trong ứng dụng: chọn máy chủ quản trị. */
export function Server({ done }: { done: (url: string) => void }) {
  const [url, set] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const go = () => {
    setBusy(true)
    setError('')
    native!('connect', { url }).then(done, (e) => setError(String(e))).finally(() => setBusy(false))
  }
  return (
    <div className="gate">
      <div>
        <Brand />
        <Card title="Kết nối máy chủ">
          <Form submit="Tiếp tục" busy={busy} onSubmit={go}>
            <Text label="Địa chỉ trang quản trị" hint="Địa chỉ bạn dùng để đăng nhập trên trình duyệt" placeholder="waf.congty.vn" inputMode="url" autoCapitalize="none" autoCorrect="off" spellCheck={false} required autoFocus value={url} set={set} />
            {error && <p className="error" role="alert">{error}</p>}
          </Form>
        </Card>
      </div>
    </div>
  )
}

export function Login({ b, server, change }: { b?: S['Branding']; server: string; change?: () => void }) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [totp, setTotp] = useState('')
  const save = useSave(() => api('POST', '/auth/login', { email, password, totp: totp || null }))
  const two = save.error?.code === 'totp_required' || save.error?.code === 'totp_invalid' || (totp !== '' && !save.error)
  return (
    <div className="gate">
      <div>
        <Brand b={b} />
        <Card>
          <Form submit="Đăng nhập" busy={save.isPending} error={save.error?.code === 'totp_required' ? null : save.error} onSubmit={() => save.mutate()}>
            <Text label="Email" type="email" autoComplete="username" required autoFocus value={email} set={setEmail} />
            <Text label="Mật khẩu" type="password" autoComplete="current-password" required value={password} set={setPassword} />
            {two && <Text label="Mã xác thực hai bước" hint="Mã 6 số trong ứng dụng xác thực" inputMode="numeric" autoComplete="one-time-code" autoFocus value={totp} set={setTotp} />}
          </Form>
        </Card>
        {change && <p className="row muted">Máy chủ: {server.replace(/^https?:\/\//, '')} <Btn small kind="quiet" onClick={change}>Đổi máy chủ</Btn></p>}
        <p className="muted">Quên mật khẩu? Nhờ quản trị viên của tổ chức gửi liên kết đặt lại{b?.support_email ? `, hoặc liên hệ ${b.support_email}` : ''}.</p>
      </div>
    </div>
  )
}

export function Activate({ b }: { b?: S['Branding'] }) {
  const qc = useQueryClient()
  const [token] = useState(() => location.hash.slice(1))
  const [password, set] = useState('')
  const [again, setAgain] = useState('')
  const save = useSave(() => api('POST', '/auth/activate', { token, password }), 'Đã đặt mật khẩu, hãy đăng nhập', () => { qc.clear(); location.assign('/') })
  return (
    <div className="gate">
      <div>
        <Brand b={b} />
        <Card title="Đặt mật khẩu">
          {token ? (
            <Form submit="Đặt mật khẩu" busy={save.isPending} error={save.error} onSubmit={() => (password === again ? save.mutate() : toast('Hai mật khẩu chưa giống nhau', true))}>
              <Text label="Mật khẩu mới" hint="Ít nhất 12 ký tự" type="password" autoComplete="new-password" minLength={12} required autoFocus value={password} set={set} />
              <Text label="Nhập lại mật khẩu" type="password" autoComplete="new-password" required value={again} set={setAgain} />
            </Form>
          ) : <p>Liên kết thiếu mã kích hoạt. Hãy mở lại đúng liên kết bạn được gửi.</p>}
        </Card>
      </div>
    </div>
  )
}
