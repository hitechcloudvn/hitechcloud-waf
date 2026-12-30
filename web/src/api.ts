import { useMutation, useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query'
import { native } from './native'
import type { components } from './schema'
import { toast } from './ui'

export type S = components['schemas']
export type Page<T> = { data: T[]; total: number; page: number; per_page: number }

export class ApiError extends Error {
  constructor(public status: number, public code: string, detail: string) {
    super(detail)
  }
}

export async function api<T = void>(method: string, path: string, body?: unknown): Promise<T> {
  let status: number, text: string
  try {
    if (native) {
      const r = await native('request', { method, path, body: body === undefined ? null : JSON.stringify(body) })
      ;[status, text] = [r.status, r.body]
    } else {
      const r = await fetch('/api/v1' + path, {
        method,
        headers: { 'X-Requested-With': 'web', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
        body: body === undefined ? undefined : JSON.stringify(body),
      })
      ;[status, text] = [r.status, await r.text()]
    }
  } catch {
    throw new ApiError(0, 'network', 'Không kết nối được máy chủ. Kiểm tra mạng rồi thử lại.')
  }
  let data: any
  try {
    data = text ? JSON.parse(text) : undefined
  } catch {
    data = undefined
  }
  if (status < 200 || status > 299) throw new ApiError(status, data?.code ?? 'http', data?.detail ?? `Máy chủ trả về lỗi ${status}`)
  return data as T
}

/** Tải tệp CSV. Ứng dụng gốc không có thư mục tải về nên chỉ dùng trong trình duyệt. */
export async function download(path: string, name: string) {
  const r = await fetch('/api/v1' + path, { headers: { 'X-Requested-With': 'web' } }).catch(() => null)
  if (!r?.ok) {
    const p = await r?.json().catch(() => null)
    throw new ApiError(r?.status ?? 0, p?.code ?? 'network', p?.detail ?? 'Không tải được tệp. Kiểm tra mạng rồi thử lại.')
  }
  const a = document.createElement('a')
  a.href = URL.createObjectURL(await r.blob())
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 60_000)
}

/** Ghép query string, bỏ các giá trị trống. */
export function qs(o: Record<string, string | number | null | undefined>) {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(o)) if (v !== null && v !== undefined && v !== '') p.set(k, String(v))
  const s = p.toString()
  return s ? '?' + s : ''
}

export function useGet<T>(path: string | null, opts: { refetch?: number } = {}) {
  return useQuery<T, ApiError>({
    queryKey: [path],
    queryFn: () => api<T>('GET', path!),
    enabled: path !== null,
    refetchInterval: opts.refetch,
    placeholderData: keepPreviousData,
  })
}

/** Thao tác ghi: làm mới dữ liệu khi xong, báo kết quả. */
export function useSave<A = void, R = unknown>(fn: (a: A) => Promise<R>, done?: string, after?: (r: R, a: A) => void) {
  const qc = useQueryClient()
  return useMutation<R, ApiError, A>({
    mutationFn: fn,
    onSuccess: (r, a) => {
      void qc.invalidateQueries()
      if (done) toast(done)
      after?.(r, a)
    },
  })
}
