import { createContext, useContext } from 'react'
import { useSearchParams } from 'react-router'
import { useGet, type Page, type S } from './api'
import { KIND } from './labels'

export const MeCtx = createContext<S['Me']>(null as unknown as S['Me'])
export const useMe = () => useContext(MeCtx)
export const useCan = () => {
  const me = useMe()
  return (p: string) => me.permissions.includes(p)
}
export const useMeta = () => useGet<S['Meta']>('/meta').data

export function Brand({ b }: { b?: S['Branding'] }) {
  return (
    <div className="brand">
      <img src={b?.logo_url || '/favicon.svg'} alt="" />
      {b?.name ?? 'HiTechCloud WAF'}
    </div>
  )
}

/** Giá trị bộ lọc nằm trên URL để chia sẻ và quay lại được. */
export function useFilter() {
  const [p, set] = useSearchParams()
  const get = (k: string) => p.get(k) ?? ''
  const put = (o: Record<string, string>) =>
    set((old) => {
      const n = new URLSearchParams(old)
      if (!('page' in o)) n.delete('page')
      for (const [k, v] of Object.entries(o)) v ? n.set(k, v) : n.delete(k)
      return n
    }, { replace: true })
  return { get, put, page: Math.max(1, Number(get('page')) || 1) }
}

/** Danh sách tổ chức người dùng thấy được; rỗng nếu là khách hàng. */
export function useOrgs() {
  const can = useCan()
  return useGet<Page<S['Org']>>(can('orgs.read') ? '/organizations?per_page=100' : null).data?.data ?? []
}

export function OrgFilter({ value, set }: { value: string; set: (v: string) => void }) {
  const orgs = useOrgs()
  if (!orgs.length) return null
  return (
    <select aria-label="Tổ chức" value={value} onChange={(e) => set(e.target.value)}>
      <option value="">Mọi tổ chức</option>
      {orgs.map((o) => <option key={o.id} value={o.id}>{o.name} ({KIND[o.kind].toLowerCase()})</option>)}
    </select>
  )
}

export function OrgPick({ value, set, label = 'Tổ chức', only }: { value: string; set: (v: string) => void; label?: string; only?: string }) {
  const me = useMe()
  const orgs = useOrgs().filter((o) => !only || o.kind === only)
  if (!orgs.length && !only) return null
  return (
    <label className="field">
      <span>{label}</span>
      <select value={value} onChange={(e) => set(e.target.value)}>
        <option value={me.org_id}>{me.org_name} (tổ chức của bạn)</option>
        {orgs.map((o) => <option key={o.id} value={o.id}>{o.name} ({KIND[o.kind].toLowerCase()})</option>)}
      </select>
    </label>
  )
}

export function useSites(org = '') {
  return useGet<Page<S['Site']>>(`/sites?per_page=100${org ? '&org_id=' + org : ''}`).data?.data ?? []
}

export function SiteFilter({ value, set, org, any = 'Mọi website' }: { value: string; set: (v: string) => void; org?: string; any?: string }) {
  const sites = useSites(org)
  return (
    <select aria-label="Website" value={value} onChange={(e) => set(e.target.value)}>
      <option value="">{any}</option>
      {sites.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
    </select>
  )
}
