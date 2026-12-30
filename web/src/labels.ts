import type { Opt, Tone } from './ui'

export const CATEGORY: Record<string, string> = {
  sqli: 'SQL injection', xss: 'Cross-site scripting (XSS)', command_injection: 'Chèn lệnh hệ thống', path_traversal: 'Duyệt thư mục trái phép',
  code_injection: 'Chèn mã thực thi', ssti: 'Chèn mẫu giao diện (SSTI)', ssrf: 'Giả mạo yêu cầu phía máy chủ (SSRF)', xxe: 'Thực thể XML ngoài (XXE)',
  nosql_injection: 'NoSQL injection', crlf_injection: 'Chèn xuống dòng (CRLF)', malicious_upload: 'Tải tệp độc hại', sensitive_file: 'Dò tệp nhạy cảm',
  scanner: 'Công cụ quét lỗ hổng', protocol_violation: 'Sai giao thức HTTP', ip_deny: 'IP trong danh sách chặn', custom_rule: 'Quy tắc tuỳ chỉnh',
  rate_limit: 'Vượt giới hạn tần suất', geo: 'Chặn theo quốc gia', bot: 'Bot và kiểm tra trình duyệt', ban: 'IP đang bị cấm tạm thời', threat_intel: 'IP trong nguồn dữ liệu xấu',
}
export const ACTION: Record<string, [string, Tone]> = {
  blocked: ['Đã chặn', 'bad'], logged: ['Chỉ ghi nhận', 'info'], challenged: ['Thử thách', 'warn'], rate_limited: ['Quá tần suất', 'warn'], banned: ['Cấm IP', 'bad'],
}
export const RULE_ACTION: Record<string, [string, Tone]> = {
  allow: ['Cho phép', 'good'], block: ['Chặn', 'bad'], challenge: ['Thử thách', 'warn'], log: ['Ghi nhận', 'info'],
}
export const MODE: Record<string, [string, Tone]> = { block: ['Đang chặn', 'good'], monitor: ['Chỉ giám sát', 'info'], off: ['Tắt bảo vệ', 'off'] }
export const FIELD: Opt[] = [
  ['path', 'Đường dẫn'], ['query', 'Query string'], ['host', 'Tên miền'], ['method', 'Phương thức'], ['ip', 'IP'], ['country', 'Quốc gia'],
  ['user_agent', 'User-Agent'], ['header', 'Header'], ['cookie', 'Cookie'], ['body', 'Nội dung'],
]
export const OP: Opt[] = [
  ['equals', 'bằng'], ['not_equals', 'khác'], ['contains', 'chứa'], ['not_contains', 'không chứa'], ['starts_with', 'bắt đầu bằng'], ['ends_with', 'kết thúc bằng'],
  ['regex', 'khớp regex'], ['in', 'thuộc danh sách'], ['not_in', 'không thuộc danh sách'], ['exists', 'có tồn tại'], ['not_exists', 'không tồn tại'],
]
export const SENS: Opt[] = [['off', 'Tắt'], ['low', 'Thấp'], ['medium', 'Vừa'], ['high', 'Cao']]
export const TOPIC: Opt[] = [['attack_spike', 'Tấn công tăng đột biến'], ['origin_errors', 'Máy chủ gốc lỗi nhiều'], ['certificate_expiring', 'Chứng chỉ sắp hết hạn'], ['quota_reached', 'Gần hoặc vượt hạn mức request']]
/** Nhóm do engine phát hiện: chỉ các nhóm này tạo được ngoại lệ từ sự kiện. */
export const isEngine = (c: string) => !['ip_deny', 'custom_rule', 'rate_limit', 'geo', 'bot', 'ban', 'threat_intel'].includes(c)
export const CHANNEL: Opt[] = [['json', 'Webhook JSON có chữ ký'], ['telegram', 'Telegram'], ['slack', 'Slack'], ['discord', 'Discord'], ['email', 'Email']]
export const BOT_ACTION: Opt[] = [['allow', 'Cho qua'], ['log', 'Chỉ ghi nhận'], ['block', 'Chặn']]
export const KIND: Record<string, string> = { platform: 'Nền tảng', reseller: 'Đại lý', client: 'Khách hàng' }
export const look = (o: Opt[], k: string) => o.find((x) => x[0] === k)?.[1] ?? k
