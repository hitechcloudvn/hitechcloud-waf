//! Trang chặn, trang thử thách và trang lỗi.

use crate::challenge::VERIFY_PATH;
use waf_types::BlockPage;

pub fn escape(s: &str) -> String {
    s.chars().fold(String::with_capacity(s.len()), |mut o, c| {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
        o
    })
}

const STYLE: &str = "body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f5f7f9;color:#17212b;font:16px/1.6 system-ui,sans-serif}main{max-width:34rem;padding:2rem}h1{font-size:1.5rem;line-height:1.3;margin:0 0 .75rem}p{margin:0 0 1rem;color:#46535f}code{font:14px ui-monospace,monospace;color:#17212b;overflow-wrap:anywhere}footer{margin-top:2rem;font-size:.875rem;color:#6a7681}@media(prefers-color-scheme:dark){body{background:#11171d;color:#e8edf1}p{color:#a9b4be}code{color:#e8edf1}footer{color:#84909b}}";

fn page(title: &str, body: &str, brand: &str) -> String {
    format!(
        "<!doctype html><html lang=\"vi\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\"><title>{title}</title><style>{STYLE}</style></head><body><main><h1>{title}</h1>{body}<footer>Bảo vệ bởi {}</footer></main></body></html>",
        escape(brand)
    )
}

/// Đoạn văn do khách hàng nhập: thoát HTML, giữ ngắt dòng.
fn text(s: &str) -> String {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| format!("<p>{}</p>", escape(l)))
        .collect()
}

fn or<'a>(s: &'a str, default: &'a str) -> &'a str {
    if s.trim().is_empty() {
        default
    } else {
        s
    }
}

pub fn blocked(id: &str, brand: &str, c: &BlockPage) -> String {
    let contact = if c.contact.trim().is_empty() {
        String::new()
    } else {
        format!("<p>Liên hệ hỗ trợ: {}</p>", escape(c.contact.trim()))
    };
    page(
        &escape(or(&c.title, "Yêu cầu đã bị chặn")),
        &format!(
            "{}<p>Mã sự kiện: <code>{}</code></p>{contact}",
            text(or(&c.message, "Hệ thống bảo vệ nhận thấy yêu cầu này có dấu hiệu không an toàn. Nếu bạn cho rằng đây là nhầm lẫn, hãy gửi mã sự kiện dưới đây cho quản trị website.")),
            escape(id)
        ),
        brand,
    )
}

pub fn maintenance(message: &str, brand: &str) -> String {
    page(
        "Website đang bảo trì",
        &text(or(
            message,
            "Chúng tôi đang nâng cấp hệ thống. Vui lòng quay lại sau ít phút.",
        )),
        brand,
    )
}

pub fn too_many(id: &str, brand: &str) -> String {
    page(
        "Bạn gửi yêu cầu quá nhanh",
        &format!(
            "<p>Vui lòng chờ một lát rồi tải lại trang.</p><p>Mã sự kiện: <code>{}</code></p>",
            escape(id)
        ),
        brand,
    )
}

pub fn status(code: u16, brand: &str) -> String {
    let (t, b) = match code {
        404 => (
            "Không tìm thấy website",
            "Tên miền này chưa được cấu hình trên hệ thống.",
        ),
        413 => (
            "Nội dung gửi lên quá lớn",
            "Hãy giảm dung lượng tệp rồi thử lại.",
        ),
        400 => (
            "Yêu cầu không hợp lệ",
            "Máy chủ không đọc được yêu cầu này.",
        ),
        408 => (
            "Hết thời gian chờ",
            "Máy chủ không nhận đủ dữ liệu. Hãy thử lại.",
        ),
        504 => ("Máy chủ gốc phản hồi quá chậm", "Hãy thử lại sau ít phút."),
        503 => (
            "Website đang tạm ngưng",
            "Vui lòng liên hệ quản trị website.",
        ),
        _ => ("Không kết nối được máy chủ gốc", "Hãy thử lại sau ít phút."),
    };
    page(t, &format!("<p>{b}</p>"), brand)
}

/// Trang tự giải bài toán SHA-256. Dùng cài đặt thuần JS vì `crypto.subtle` không có trên HTTP.
pub fn challenge(puzzle: &str, return_to: &str, brand: &str) -> String {
    let js = r#"(function(){
var d=document.getElementById('d').dataset,p=d.p+':',K=[],H=[],n=2,i;
function f(x){return(x-Math.floor(x))*4294967296|0}
for(;K.length<64;n++){for(i=2;i*i<=n&&n%i;i++);if(i*i>n){if(H.length<8)H.push(f(Math.pow(n,1/2)));K.push(f(Math.pow(n,1/3)))}}
function first(s){var b=[],l=s.length,w=new Int32Array(64),h=H.slice(),o,t,a;
for(i=0;i<l;i++)b[i>>2]|=s.charCodeAt(i)<<(24-i%4*8);b[l>>2]|=128<<(24-l%4*8);var N=((l+8>>6)+1)*16;b[N-1]=l*8;
for(o=0;o<N;o+=16){a=h.slice();for(t=0;t<64;t++){if(t<16)w[t]=b[o+t]|0;else{var x=w[t-15],y=w[t-2];
w[t]=(w[t-16]+w[t-7]+((x>>>7|x<<25)^(x>>>18|x<<14)^x>>>3)+((y>>>17|y<<15)^(y>>>19|y<<13)^y>>>10))|0}
var e=a[4],q=a[0],u=(a[7]+((e>>>6|e<<26)^(e>>>11|e<<21)^(e>>>25|e<<7))+((e&a[5])^(~e&a[6]))+K[t]+w[t])|0,
v=(((q>>>2|q<<30)^(q>>>13|q<<19)^(q>>>22|q<<10))+((q&a[1])^(q&a[2])^(a[1]&a[2])))|0;
a=[(u+v)|0,a[0],a[1],a[2],(a[3]+u)|0,a[4],a[5],a[6]]}for(t=0;t<8;t++)h[t]=(h[t]+a[t])|0}return h[0]}
var c=0;(function run(){var e=c+4000;for(;c<e;c++)if(first(p+c)>>>16===0){
location.replace(d.v+'?p='+encodeURIComponent(d.p)+'&n='+c+'&r='+encodeURIComponent(d.r));return}setTimeout(run,0)})();
})()"#;
    page(
        "Đang kiểm tra trình duyệt",
        &format!(
            "<p>Quá trình này diễn ra tự động và chỉ mất vài giây.</p><noscript><p>Trang này cần JavaScript. Hãy bật JavaScript rồi tải lại.</p></noscript><div id=\"d\" data-p=\"{}\" data-r=\"{}\" data-v=\"{VERIFY_PATH}\"></div><script>{js}</script>",
            escape(puzzle),
            escape(return_to)
        ),
        brand,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn customer_text_is_never_html() {
        let c = BlockPage {
            title: "<script>a</script>".into(),
            message: "Dòng 1\n<img src=x onerror=alert(1)>".into(),
            contact: "<b>x</b>".into(),
        };
        let h = blocked("id", "x", &c);
        assert!(!h.contains("<script>") && !h.contains("<img") && !h.contains("<b>"));
        assert!(h.contains("<p>Dòng 1</p>"));
        assert!(blocked("id", "x", &BlockPage::default()).contains("Yêu cầu đã bị chặn"));
    }
}
