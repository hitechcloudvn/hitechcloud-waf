import { useEffect, useState } from 'react'
import { api, type S } from './api'
import { CATEGORY } from './labels'
import { native } from './native'

const KEY = 'hwaf.notify'
const EVERY = 60_000
/** Không báo dồn dập khi bị tấn công kéo dài. */
const QUIET = 5 * 60_000

export function useNotifySetting() {
  const [on, set] = useState(() => localStorage.getItem(KEY) === '1')
  const change = async (v: boolean) => {
    // Gửi thử ngay để hệ điều hành xin quyền; bị từ chối thì công tắc giữ nguyên trạng thái tắt.
    if (v) await native!('notify', { title: 'HiTechCloud WAF', body: 'Bạn sẽ được báo khi có tấn công bị chặn.' })
    localStorage.setItem(KEY, v ? '1' : '0')
    set(v)
  }
  return [on, change] as const
}

/** Báo bằng thông báo hệ thống khi có request bị chặn, chỉ trong ứng dụng và khi ứng dụng đang chạy. */
export function useAttackNotice(allowed: boolean) {
  useEffect(() => {
    if (!native || !allowed) return
    let from = new Date().toISOString()
    let last = 0
    const t = setInterval(async () => {
      if (localStorage.getItem(KEY) !== '1' || Date.now() - last < QUIET) return
      const now = new Date().toISOString()
      try {
        const p = await api<S['EventPage']>('GET', `/events?action=blocked&limit=100&from=${encodeURIComponent(from)}`)
        from = now
        const e = p.data[0]
        if (!e) return
        last = Date.now()
        await native!('notify', { title: `${p.next_cursor ? 'Hơn 100' : p.data.length} request bị chặn`, body: `Mới nhất: ${CATEGORY[e.category] ?? e.category} vào ${e.site_name} từ ${e.client_ip}` })
      } catch { /* mất mạng: thử lại ở lượt sau, giữ nguyên mốc thời gian */ }
    }, EVERY)
    return () => clearInterval(t)
  }, [allowed])
}
