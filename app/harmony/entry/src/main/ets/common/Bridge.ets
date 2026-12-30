import { common, Want } from '@kit.AbilityKit';
import { url } from '@kit.ArkTS';
import { webview } from '@kit.ArkWeb';
import { http } from '@kit.NetworkKit';
import { notificationManager } from '@kit.NotificationKit';
import { loadSession, saveSession, Session } from './Session';

const COOKIE = 'hwaf_session';
const MAX_REPLY = 20 * 1024 * 1024;

interface UrlArg { url: string; }
interface RequestArg { method: string; path: string; body: string | null; }
interface Reply { status: number; body: string; }
interface NoticeArg { title: string; body: string; }
interface Branding { name?: string; }

/** Chuẩn hoá địa chỉ người dùng gõ. Chỉ HTTPS, trừ máy cục bộ. */
export function parseServer(raw: string): string {
  const t = raw.trim();
  let u: url.URL;
  try {
    u = url.URL.parseURL(t.includes('://') ? t : `https://${t}`);
  } catch (_) {
    throw new Error('Địa chỉ không hợp lệ');
  }
  const local = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
  if (!u.hostname || !(u.protocol === 'https:' || (u.protocol === 'http:' && local))) {
    throw new Error('Máy chủ phải dùng https');
  }
  return u.origin;
}

function apiUrl(server: string, path: string): string {
  const u = url.URL.parseURL(`${server}/api/v1${path}`);
  if (!path.startsWith('/') || u.origin !== server || !u.pathname.startsWith('/api/v1/')) {
    throw new Error('Đường dẫn không hợp lệ');
  }
  return u.href;
}

/** Token trong Set-Cookie; chuỗi rỗng nghĩa là máy chủ đã xoá phiên, null là không đổi. */
function cookieToken(header: Object): string | null {
  const raw = (header as Record<string, Object>)['set-cookie'];
  if (!raw) {
    return null;
  }
  const lines: string[] = Array.isArray(raw) ? raw as string[] : String(raw).split('\n');
  for (const line of lines) {
    const pair = line.split(';')[0];
    const eq = pair.indexOf('=');
    if (eq > 0 && pair.substring(0, eq).trim() === COOKIE) {
      return pair.substring(eq + 1).trim();
    }
  }
  return null;
}

/** Nhận lệnh từ giao diện web (xem web/src/native.ts). JavaScript không đọc được token. */
export class Bridge {
  private session: Session = loadSession();
  private web: webview.WebviewController;
  private context: common.UIAbilityContext;

  constructor(web: webview.WebviewController, context: common.UIAbilityContext) {
    this.web = web;
    this.context = context;
  }

  call(id: number, cmd: string, args: string): void {
    this.run(cmd, args).then((v: string) => this.reply(id, true, v)).catch((e: Error) => this.reply(id, false, e.message));
  }

  private reply(id: number, ok: boolean, value: string): void {
    this.web.runJavaScript(`window.__hwafReply(${Number(id)}, ${ok}, ${JSON.stringify(value)})`);
  }

  private async run(cmd: string, args: string): Promise<string> {
    switch (cmd) {
      case 'server':
        return JSON.stringify(this.session.server);
      case 'connect':
        return JSON.stringify(await this.connect((JSON.parse(args) as UrlArg).url));
      case 'forget':
        this.set({ server: null, token: null });
        return 'null';
      case 'request':
        return JSON.stringify(await this.request(JSON.parse(args) as RequestArg));
      case 'open':
        await this.open((JSON.parse(args) as UrlArg).url);
        return 'null';
      case 'notify':
        await this.notify(JSON.parse(args) as NoticeArg);
        return 'null';
      default:
        throw new Error('Lệnh không hợp lệ');
    }
  }

  private set(s: Session): void {
    this.session = s;
    saveSession(s);
  }

  private async connect(raw: string): Promise<string> {
    const server = parseServer(raw);
    const r = await this.send(server, null, { method: 'GET', path: '/branding', body: null });
    let name: string | undefined;
    try {
      name = (JSON.parse(r.body) as Branding).name;
    } catch (_) {
      name = undefined;
    }
    if (r.status !== 200 || typeof name !== 'string') {
      throw new Error('Địa chỉ này không phải trang quản trị HiTechCloud WAF');
    }
    this.set({ server: server, token: null });
    return server;
  }

  private async request(a: RequestArg): Promise<Reply> {
    const server = this.session.server;
    if (server === null) {
      throw new Error('Chưa chọn máy chủ');
    }
    return await this.send(server, this.session.token, a);
  }

  private async send(server: string, token: string | null, a: RequestArg): Promise<Reply> {
    const header: Record<string, string> = { 'x-requested-with': 'app', 'user-agent': 'HiTechCloud-WAF-App/0.2.1 (harmonyos)' };
    if (token) {
      header['cookie'] = `${COOKIE}=${token}`;
    }
    if (a.body !== null) {
      header['content-type'] = 'application/json';
    }
    let method: http.RequestMethod;
    switch (a.method) {
      case 'GET': method = http.RequestMethod.GET; break;
      case 'POST': method = http.RequestMethod.POST; break;
      case 'PUT': method = http.RequestMethod.PUT; break;
      case 'DELETE': method = http.RequestMethod.DELETE; break;
      case 'PATCH':
        // http của HarmonyOS không có PATCH; máy chủ chấp nhận POST kèm header này.
        method = http.RequestMethod.POST;
        header['x-http-method-override'] = 'PATCH';
        break;
      default: throw new Error('Phương thức không hợp lệ');
    }
    const target = apiUrl(server, a.path);
    const client = http.createHttp();
    try {
      const r = await client.request(target, {
        method: method,
        header: header,
        extraData: a.body ?? undefined,
        expectDataType: http.HttpDataType.STRING,
        usingCache: false,
        connectTimeout: 10000,
        readTimeout: 30000,
        maxLimit: MAX_REPLY
      });
      const t = cookieToken(r.header);
      // Người dùng có thể đã đổi máy chủ trong lúc chờ: không ghi đè lựa chọn mới.
      if (t !== null && this.session.server === server) {
        this.set({ server: server, token: t === '' ? null : t });
      }
      return { status: r.responseCode as number, body: r.result as string };
    } catch (_) {
      throw new Error('Không kết nối được máy chủ. Kiểm tra địa chỉ và mạng.');
    } finally {
      client.destroy();
    }
  }

  private async notify(a: NoticeArg): Promise<void> {
    if (!await notificationManager.isNotificationEnabled()) {
      try {
        await notificationManager.requestEnableNotification(this.context);
      } catch (_) {
        throw new Error('Thiết bị đang tắt thông báo của ứng dụng này');
      }
    }
    await notificationManager.publish({
      id: 1,
      content: {
        notificationContentType: notificationManager.ContentType.NOTIFICATION_CONTENT_BASIC_TEXT,
        normal: { title: a.title.substring(0, 200), text: a.body.substring(0, 300) }
      }
    });
  }

  private async open(href: string): Promise<void> {
    const full = href.startsWith('/') ? `${this.session.server ?? ''}${href}` : href;
    if (!/^(https?|mailto):/i.test(full)) {
      throw new Error('Liên kết không hợp lệ');
    }
    const want: Want = { action: 'ohos.want.action.viewData', entities: ['entity.system.browsable'], uri: full };
    await this.context.startAbility(want);
  }
}
