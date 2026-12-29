import { asset } from '@kit.AssetStoreKit';
import { util } from '@kit.ArkTS';

/** Máy chủ đã chọn và token phiên, lưu trong Asset Store (mã hoá bằng khoá phần cứng của thiết bị). */
export interface Session {
  server: string | null;
  token: string | null;
}

const ALIAS = 'session';
const bytes = (s: string): Uint8Array => new util.TextEncoder().encodeInto(s);

export function loadSession(): Session {
  try {
    const q: asset.AssetMap = new Map();
    q.set(asset.Tag.ALIAS, bytes(ALIAS));
    q.set(asset.Tag.RETURN_TYPE, asset.ReturnType.ALL);
    const r = asset.querySync(q);
    if (r.length > 0) {
      const raw = r[0].get(asset.Tag.SECRET) as Uint8Array;
      return JSON.parse(util.TextDecoder.create('utf-8').decodeToString(raw)) as Session;
    }
  } catch (_) {
    // Chưa lưu lần nào.
  }
  return { server: null, token: null };
}

export function saveSession(s: Session): void {
  const q: asset.AssetMap = new Map();
  q.set(asset.Tag.ALIAS, bytes(ALIAS));
  try {
    asset.removeSync(q);
  } catch (_) {
    // Không có gì để xoá.
  }
  if (s.server === null) {
    return;
  }
  q.set(asset.Tag.SECRET, bytes(JSON.stringify(s)));
  q.set(asset.Tag.ACCESSIBILITY, asset.Accessibility.DEVICE_FIRST_UNLOCKED);
  q.set(asset.Tag.SYNC_TYPE, asset.SyncType.THIS_DEVICE);
  try {
    asset.addSync(q);
  } catch (e) {
    console.error('không lưu được phiên: ' + JSON.stringify(e));
  }
}
