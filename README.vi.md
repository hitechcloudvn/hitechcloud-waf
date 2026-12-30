<p align="center"><img src="docs/presentation/images/banner-vi.png" alt="HiTechCloud WAF: Tường lửa ứng dụng web để cung cấp cho khách hàng, có đại lý, gói dịch vụ và REST API đầy đủ"></p>

# HiTechCloud WAF

[English](README.md) · **Tiếng Việt**

HiTechCloud WAF đứng trước website và chặn tấn công trước khi tới máy chủ gốc. Sản phẩm làm theo kiểu dịch vụ: nền tảng quản lý đại lý, đại lý quản lý khách hàng, khách hàng tự bảo vệ website của mình. Bộ phát hiện, gateway và API viết bằng Rust. Giao diện web chỉ dùng REST API công khai, nên thao tác nào trên màn hình cũng tự động hoá được.

**Showcase**: [tính năng, luồng xử lý, thành phần](docs/presentation/SHOWCASE.vi.md) · **Bài giới thiệu**: [PowerPoint](docs/presentation/hitechcloud-waf-vi.pptx), [PDF](docs/presentation/hitechcloud-waf-vi.pdf)

<p align="center"><img src="docs/presentation/images/features-vi.png" alt="Làm được những gì: Phát hiện tấn công; Kiểm soát lưu lượng; TLS và tên miền; Báo cáo; Cảnh báo; Bán lại"></p>

<p align="center">
<img src="docs/presentation/images/shot-overview.png" width="32%" alt="Tổng quan 24 giờ, lưu lượng giả lập">
<img src="docs/presentation/images/shot-events.png" width="32%" alt="Một request bị chặn và quy tắc đã chặn nó">
<img src="docs/presentation/images/shot-website.png" width="32%" alt="Website mẫu: hai trang đang chặn, một trang chỉ ghi nhận">
</p>

## Cách hoạt động

<p align="center"><img src="docs/presentation/images/flow-vi.png" alt="Request tới gateway → Danh sách và giới hạn → Bộ phát hiện kiểm tra → Quyết định → Ghi sự kiện"></p>

## Cài đặt

Cần Docker và một tên miền có HTTPS cho trang quản trị.

```bash
cp .env.example .env
```

Điền `.env`, rồi chạy:

```bash
docker compose up -d --build
```

Lấy liên kết đặt mật khẩu cho tài khoản quản trị đầu tiên:

```bash
docker compose logs api | grep activate
```

Đặt reverse proxy có HTTPS trước cổng 8080. Đăng nhập, mở trang **Gateway**, tạo một gateway và chép token vào `WAF_NODE_TOKEN`. Sau đó:

```bash
docker compose --profile gateway up -d
```

Để thêm gateway trên máy khác, chạy `waf-gateway` với `WAF_CONTROL_URL` là địa chỉ HTTPS của `waf-api` và một token riêng.

`WAF_SECRET_KEY` mã hoá khoá riêng TLS và mã xác thực hai bước. Sao lưu khoá này tách khỏi cơ sở dữ liệu; mất khoá thì không đọc lại được các dữ liệu đó.

Các biến môi trường được giải thích trong `.env.example` và `waf-api --help`, `waf-gateway --help`.

## REST API

Tài liệu tương tác ở `/docs`, đặc tả OpenAPI 3.1 ở `/api/openapi.json` và [docs/openapi.json](docs/openapi.json). Giao diện web chỉ dùng API này, nên mọi thao tác trên giao diện đều tự động hoá được.

Tạo khoá ở trang **Khoá API**, chỉ cấp quyền cần dùng.

```bash
export WAF=https://waf.example.vn/api/v1 KEY=hwaf_...
```

Thêm website:

```bash
curl -s "$WAF/sites" -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"name":"Cửa hàng","domains":["shop.example.vn"],"upstreams":[{"host":"203.0.113.10","port":443,"tls":true}]}'
```

Bật trang bảo trì (chỉ các trường gửi lên trong `policy` được thay bằng giá trị mới; trường không gửi trở về mặc định, nên hãy đọc `policy` hiện tại trước rồi sửa):

```bash
curl -s "$WAF/sites/$ID" -H "Authorization: Bearer $KEY" | jq '{policy: (.policy | .maintenance.enabled = true)}' \
  | curl -s -X PATCH "$WAF/sites/$ID" -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' -d @-
```

| Việc cần làm | Đường dẫn |
|---|---|
| Đánh dấu báo nhầm | `POST /events/{id}/exception` |
| Hồ sơ một IP | `GET /ips/{ip}` |
| Áp dụng bộ quy tắc có sẵn | `GET /rule-templates`, `POST /sites/{id}/templates/{key}` |
| Mức sử dụng theo tháng | `GET /reports/usage?month=2026-12` |
| Xuất CSV | `GET /events/export`, `GET /reports/usage/export` |
| Nguồn IP xấu | `/threat-feeds` |
| Kênh cảnh báo | `/webhooks` với `kind` là `json`, `telegram`, `slack`, `discord`, `email` |

Lỗi theo RFC 9457, trường `code` ổn định để lập trình. Tài nguyên ngoài phạm vi của bạn trả về 404. Client không gửi được `PATCH` thì dùng `POST` kèm `X-HTTP-Method-Override: PATCH`.

## Ứng dụng

Bộ cài nằm trong mục Releases. Lần đầu mở, nhập địa chỉ trang quản trị. Token đăng nhập do phần gốc của ứng dụng giữ, JavaScript không đọc được.

Để phát hành rộng rãi cần chứng chỉ của công ty:

| Nền tảng | Cần có | Khi chưa có |
|---|---|---|
| Windows | Chứng chỉ ký mã | SmartScreen cảnh báo khi cài |
| macOS | Apple Developer ID và công chứng | Gatekeeper chặn, người dùng phải cho phép bằng tay |
| iOS | Apple Developer | Chỉ có bản cho máy ảo |
| Android | Keystore, đặt trong các secret `ANDROID_*` | APK ký tạm: phải gỡ bản cũ khi nâng cấp, không lên được CH Play |
| HarmonyOS | Tài khoản AppGallery và DevEco Studio | Tệp `.hap` chưa ký, chưa cài được lên máy thật |

## Phát triển

Cần Rust, Node 22 và PostgreSQL 16.

```bash
DATABASE_URL=postgres://waf:waf@localhost/waf cargo test --workspace
```

```bash
cd web && npm ci && npm run build
```

```bash
DATABASE_URL=postgres://waf:waf@localhost/waf_e2e tests/e2e.py target/release
```

Sau khi đổi API, sinh lại `docs/openapi.json` bằng `waf-api openapi` rồi chạy `npm run gen` trong `web`. CI báo lỗi nếu quên.

Phát hành: nâng `version` trong `Cargo.toml`, `app/src-tauri/Cargo.toml`, `app/harmony/AppScope/app.json5`, thêm mục vào `CHANGELOG.md`, gộp vào nhánh mặc định. Sau đó mở **Actions**, chọn **Phát hành**, bấm **Run workflow**: GitHub kiểm thử, dựng bộ cài rồi tạo tag và bản phát hành. Đẩy tag `vX.Y.Z` bằng git cũng cho kết quả như vậy.

## Đo khả năng phát hiện

Trên bộ mẫu của [blazehttp](https://github.com/chaitin/blazehttp), một nửa dùng để tinh chỉnh, nửa còn lại chỉ để đo:

| Nửa để đo | Kết quả |
|---|---|
| Phát hiện | 92,10% trong 329 mẫu tấn công |
| Báo nhầm | 0,19% trong 16.509 mẫu hợp lệ |
| Chính xác | 99,66% |

Hai nửa lấy từ cùng một nguồn nên kết quả thực tế có thể thấp hơn. Với website mới, nên để chế độ ghi nhận vài ngày trước khi chuyển sang chặn.

## Giới hạn hiện tại

- Mỗi gateway đếm tần suất riêng; nhiều gateway thì tổng thực tế có thể cao hơn ngưỡng.
- Không kiểm tra nội dung phản hồi và dữ liệu trong khung WebSocket.
- Vượt hạn mức request hằng tháng chỉ cảnh báo, không ngừng phục vụ.
- Ứng dụng chỉ thông báo khi đang chạy. Để nhận cảnh báo mọi lúc, dùng Telegram hoặc email.
- Xuất CSV trong giao diện chỉ có trên trình duyệt.

Cơ sở thiết kế và các dự án đã tham khảo: [docs/nghien-cuu.md](docs/nghien-cuu.md).

## Giấy phép

Apache License 2.0 kèm [Commons Clause](https://commonsclause.com/). Toàn văn trong [LICENSE](LICENSE).

- **Được**: xem, dùng, sửa và chia sẻ mã nguồn, gồm cả dùng để bảo vệ website của chính bạn.
- **Không được**: bán phần mềm này, hoặc thu phí cho sản phẩm hay dịch vụ có giá trị chủ yếu đến từ nó, như cho thuê WAF, hosting hay hỗ trợ có trả phí.

Vì có điều khoản cấm bán, đây là phần mềm công khai mã nguồn, không phải mã nguồn mở theo định nghĩa của OSI. Phần tóm tắt này không thay thế nội dung trong `LICENSE`. Muốn dùng thương mại, hãy liên hệ HiTechCloud để có giấy phép riêng.

## Tài liệu dự án

[Giấy phép](LICENSE) · [Chính sách bảo mật](SECURITY.md) · [Đóng góp](CONTRIBUTING.md) · [Quy tắc ứng xử](CODE_OF_CONDUCT.md) · [Hỗ trợ](SUPPORT.md) · [Nhật ký thay đổi](CHANGELOG.md)
