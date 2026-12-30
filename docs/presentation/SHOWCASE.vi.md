<p align="center"><img src="images/banner-vi.png" alt="HiTechCloud WAF"></p>

# Showcase: HiTechCloud WAF

[English](SHOWCASE.md) · **Tiếng Việt** · [Về README](../../README.vi.md)

Tường lửa ứng dụng web để cung cấp cho khách hàng, có đại lý, gói dịch vụ và REST API đầy đủ.

Tải về: [PowerPoint](hitechcloud-waf-vi.pptx) · [PDF](hitechcloud-waf-vi.pdf)

## Vì sao cần WAF phía trước

| Trước đây | Với dự án này |
| --- | --- |
| Website chạy mã mà không ai kịp vá | Các kiểu tấn công đã biết bị chặn ngay ở gateway |
| Bật chặn có thể chặn nhầm đơn hàng thật | Chạy chế độ ghi nhận trước, báo nhầm thì tạo ngoại lệ |
| Mỗi khách hàng cần quyền truy cập riêng | Ba cấp nền tảng, đại lý, khách hàng, mỗi cấp có vai trò riêng |

## Làm được những gì

<img src="images/features-vi.png" alt="Phát hiện tấn công; Kiểm soát lưu lượng; TLS và tên miền; Báo cáo; Cảnh báo; Bán lại">

## Hình ảnh thực tế

**Tổng quan 24 giờ, lưu lượng giả lập**

<img src="../../docs/presentation/images/shot-overview.png" alt="Tổng quan 24 giờ, lưu lượng giả lập">

**Một request bị chặn và quy tắc đã chặn nó**

<img src="../../docs/presentation/images/shot-events.png" alt="Một request bị chặn và quy tắc đã chặn nó">

**Website mẫu: hai trang đang chặn, một trang chỉ ghi nhận**

<img src="../../docs/presentation/images/shot-website.png" alt="Website mẫu: hai trang đang chặn, một trang chỉ ghi nhận">

## Một request đi qua những bước nào

<img src="images/flow-vi.png" alt="Request tới gateway → Danh sách và giới hạn → Bộ phát hiện kiểm tra → Quyết định → Ghi sự kiện">

## Các thành phần chính

| Thành phần | Nhiệm vụ |
| --- | --- |
| crates/waf-engine | Thư viện phát hiện tấn công |
| crates/waf-gateway | Reverse proxy trên Pingora: TLS, HTTP/2, chặn, thử thách, giới hạn tần suất |
| crates/waf-api | REST API, phân quyền, ACME, cảnh báo, báo cáo; kèm giao diện web |
| web | Giao diện quản trị bằng React |
| app | Ứng dụng Windows, macOS, Linux, Android, iOS (Tauri) và HarmonyOS (ArkTS) |

## Cài bằng Docker

1. Chuẩn bị Docker và một tên miền có HTTPS cho trang quản trị
2. Điền .env, chạy API rồi mở liên kết đặt mật khẩu
3. Tạo gateway, điền token rồi khởi động gateway
4. Thêm website ở chế độ ghi nhận và theo dõi sự kiện vài ngày

```bash
cp .env.example .env          # fill in the values
docker compose up -d --build

# one-time link to set the first admin password
docker compose logs api | grep activate

# create a gateway in the admin site, copy its token
# into WAF_NODE_TOKEN, then start the gateway
docker compose --profile gateway up -d
```

## Kết quả đo và giới hạn

- **Chỉ đo trên một nguồn mẫu.** Phát hiện 92,10% trong 329 mẫu tấn công, báo nhầm 0,19% trong 16.509 mẫu hợp lệ, trên nửa không dùng để tinh chỉnh.
- **Mỗi gateway đếm riêng.** Nhiều gateway thì tổng thực tế có thể cao hơn ngưỡng tần suất.
- **Không kiểm tra phản hồi.** Nội dung phản hồi và dữ liệu trong khung WebSocket không được kiểm tra.
- **Công khai mã nguồn, không được bán lại.** Apache 2.0 kèm Commons Clause. Bán phần mềm hay dịch vụ WAF dựa trên nó cần giấy phép riêng.

## Xem trước bài giới thiệu

[<img src="images/deck-vi.png" alt="Xem trước bài giới thiệu">](hitechcloud-waf-vi.pdf)
