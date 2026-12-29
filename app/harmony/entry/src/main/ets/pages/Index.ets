import { common } from '@kit.AbilityKit';
import { webview } from '@kit.ArkWeb';
import { Bridge } from '../common/Bridge';

/** Tên miền ảo: mọi request tới đây được trả từ tệp đóng gói sẵn, không ra mạng. */
const ORIGIN = 'https://app.hwaf.invalid';
const CSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' https: data:; base-uri 'none'; form-action 'none'";

const MIME: Record<string, string> = {
  'html': 'text/html',
  'js': 'text/javascript',
  'css': 'text/css',
  'svg': 'image/svg+xml',
  'woff2': 'font/woff2',
  'woff': 'font/woff',
  'png': 'image/png'
};

@Entry
@Component
struct Index {
  private web: webview.WebviewController = new webview.WebviewController();
  private context: common.UIAbilityContext = this.getUIContext().getHostContext() as common.UIAbilityContext;
  private bridge: Bridge = new Bridge(this.web, this.context);

  private asset(address: string): WebResourceResponse {
    let path = address.substring(ORIGIN.length + 1).split(/[?#]/)[0];
    // Đường dẫn trang của ứng dụng một trang đều trả về index.html.
    if (!path.startsWith('assets/') && path !== 'favicon.svg') {
      path = 'index.html';
    }
    const r = new WebResourceResponse();
    r.setResponseEncoding('utf-8');
    try {
      const data = this.context.resourceManager.getRawFileContentSync(`web/${path}`);
      r.setResponseData(data.buffer as ArrayBuffer);
      r.setResponseCode(200);
      r.setReasonMessage('OK');
    } catch (_) {
      r.setResponseData('');
      r.setResponseCode(404);
      r.setReasonMessage('Not Found');
    }
    const type = MIME[path.split('.').pop() ?? ''] ?? 'application/octet-stream';
    r.setResponseMimeType(type);
    r.setResponseHeader([
      { headerKey: 'Content-Type', headerValue: type },
      { headerKey: 'Content-Security-Policy', headerValue: CSP },
      { headerKey: 'Access-Control-Allow-Origin', headerValue: ORIGIN }
    ]);
    return r;
  }

  build() {
    Column() {
      Web({ src: `${ORIGIN}/`, controller: this.web })
        .width('100%')
        .layoutWeight(1)
        .domStorageAccess(true)
        .fileAccess(false)
        .geolocationAccess(false)
        .zoomAccess(false)
        .darkMode(WebDarkMode.Auto)
        .javaScriptProxy({ object: this.bridge, name: 'hwafNative', methodList: ['call'], controller: this.web })
        .onInterceptRequest((e) => {
          const address = e.request.getRequestUrl();
          // null nghĩa là để WebView tự tải (chỉ còn ảnh logo https theo CSP).
          return address.startsWith(`${ORIGIN}/`) ? this.asset(address) : null!;
        })
        // Cầu nối chỉ dành cho giao diện đóng gói sẵn: chặn chuyển trang ra ngoài.
        .onLoadIntercept((e) => !e.data.getRequestUrl().startsWith(`${ORIGIN}/`))
    }
    .width('100%')
    .height('100%')
    .backgroundColor('#10262C')
  }

  onBackPress(): boolean {
    if (this.web.accessBackward()) {
      this.web.backward();
      return true;
    }
    return false;
  }
}
