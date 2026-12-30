/**
 * Cầu nối khi giao diện chạy trong ứng dụng (Tauri hoặc HarmonyOS).
 *
 * Phần gốc của ứng dụng giữ phiên đăng nhập và tự gọi API; JavaScript không bao giờ thấy token.
 */
export type Reply = { status: number; body: string }
type Calls = {
  /** Địa chỉ máy chủ đã chọn, `null` nếu chưa có. */
  server: [Record<string, never>, string | null]
  /** Kiểm tra rồi lưu địa chỉ máy chủ, trả về địa chỉ đã chuẩn hoá. */
  connect: [{ url: string }, string]
  /** Quên máy chủ và phiên đăng nhập. */
  forget: [Record<string, never>, null]
  request: [{ method: string; path: string; body: string | null }, Reply]
  /** Hiện thông báo của hệ điều hành; lần đầu sẽ xin quyền. */
  notify: [{ title: string; body: string }, null]
  /** Mở liên kết bằng trình duyệt hoặc ứng dụng thư của thiết bị. */
  open: [{ url: string }, null]
}
type Call = <K extends keyof Calls>(cmd: K, args: Calls[K][0]) => Promise<Calls[K][1]>

declare global {
  interface Window {
    __TAURI__?: { core: { invoke: (cmd: string, args: unknown) => Promise<never> } }
    /** Đối tượng do ArkWeb gắn vào; kết quả trả về qua `__hwafReply`. */
    hwafNative?: { call: (id: number, cmd: string, args: string) => void }
    __hwafReply?: (id: number, ok: boolean, value: string) => void
  }
}

function harmony(n: NonNullable<Window['hwafNative']>): Call {
  let seq = 0
  const waiting = new Map<number, [(v: never) => void, (e: string) => void]>()
  window.__hwafReply = (id, ok, value) => {
    const w = waiting.get(id)
    waiting.delete(id)
    if (ok) w?.[0](JSON.parse(value) as never)
    else w?.[1](value)
  }
  return (cmd, args) =>
    new Promise((ok, no) => {
      waiting.set(++seq, [ok, no])
      n.call(seq, cmd, JSON.stringify(args))
    })
}

const tauri = window.__TAURI__?.core
/** `null` khi chạy trong trình duyệt. */
export const native: Call | null = tauri ? (cmd, args) => tauri.invoke(cmd, args) : window.hwafNative ? harmony(window.hwafNative) : null

if (native) {
  // Liên kết ra ngoài mở bằng trình duyệt của thiết bị, không mở trong cửa sổ ứng dụng.
  document.addEventListener('click', (e) => {
    const a = (e.target as Element).closest('a')
    const href = a?.getAttribute('href')
    if (!a || !href || !(a.target === '_blank' || href.startsWith('mailto:'))) return
    e.preventDefault()
    void native('open', { url: href })
  })
}
