# Nghiên cứu trước khi làm

| Dự án | Điểm rút ra |
|---|---|
| [SafeLine](https://github.com/chaitin/SafeLine) | Tách mặt phẳng dữ liệu và quản trị; phân tích ngữ nghĩa thay vì chỉ dùng regex; thử thách trình duyệt. Engine phân tích không có mã nguồn mở. |
| [Coraza](https://github.com/corazawaf/coraza) và [OWASP CRS](https://github.com/coreruleset/coreruleset) | Phân loại tấn công, mức độ nhạy. Bộ quy tắc regex lớn cần nhiều công tinh chỉnh báo nhầm. |
| [BunkerWeb](https://github.com/bunkerity/bunkerweb) | Danh sách IP xấu, giới hạn tần suất và ACME tích hợp sẵn. |
| [open-appsec](https://github.com/openappsec/openappsec) | Chế độ ghi nhận trước khi chặn. |
| [Pingora](https://github.com/cloudflare/pingora) | Nền tảng reverse proxy bằng Rust, dùng trực tiếp trong gateway. |

Không chép mã nguồn hay quy tắc từ các dự án này; Pingora được dùng như thư viện theo giấy phép Apache-2.0.

## Bot tìm kiếm

Xác minh bằng DNS ngược rồi phân giải xuôi lại, theo tài liệu của [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests) và [Yandex](https://yandex.com/bots). Khi DNS không trả lời, bot được coi là chưa rõ: không miễn kiểm tra và cũng không bị chặn vì giả danh.

## Nguồn IP xấu

Giao diện gợi ý [Spamhaus DROP](https://www.spamhaus.org/drop/), dữ liệu © The Spamhaus Project. Theo [điều khoản](https://www.spamhaus.org/drop/terms/) phải ghi nguồn và không tải quá một lần mỗi giờ; chu kỳ mặc định của hệ thống là 12 giờ. Dải IP riêng, dải dành riêng và dải quá rộng luôn bị bỏ qua để một nguồn hỏng không chặn toàn bộ Internet.
