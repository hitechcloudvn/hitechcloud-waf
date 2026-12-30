# Nhật ký thay đổi

## 0.2.1

- Giấy phép chuyển từ độc quyền sang Apache License 2.0 kèm Commons Clause: được dùng, sửa và chia sẻ, không được bán. `LICENSE` có trong mọi bộ cài, gói máy chủ và image Docker.
- Không thay đổi tính năng hay cơ sở dữ liệu so với 0.2.0.

## 0.2.0

### Tính năng mới
- **Ngoại lệ báo nhầm**: tạo thẳng từ một sự kiện, chỉ bỏ qua đúng loại tấn công, vị trí và đường dẫn đó.
- **Quản lý bot**: chọn cho qua, ghi nhận hoặc chặn bot thu thập dữ liệu cho AI và bot SEO. Googlebot, Bingbot, Applebot, YandexBot và Baiduspider được xác minh bằng DNS ngược; bot giả danh bị chặn.
- **Nguồn IP xấu**: nền tảng khai báo danh sách như Spamhaus DROP, hệ thống tự cập nhật; từng website bật hoặc tắt.
- **Trang bảo trì** và **trang chặn** có nội dung riêng cho từng website.
- **Bộ quy tắc có sẵn**: WordPress, Laravel, REST API, chống dò mật khẩu, chặn truy cập bất thường.
- **Hồ sơ IP**: lịch sử tấn công, nguồn IP xấu và danh sách IP có liên quan.
- **Mức sử dụng theo tháng** của từng tổ chức, giữ lại cả khi website bị xoá.
- **Xuất CSV** cho sự kiện và mức sử dụng.
- **Kênh cảnh báo** Telegram, Slack, Discord và email, bên cạnh webhook JSON có chữ ký. Thêm cảnh báo khi máy chủ gốc lỗi nhiều.
- **Thông báo của hệ điều hành** trong ứng dụng, khi ứng dụng đang chạy.

Mọi tính năng ở trên, trừ thông báo trong ứng dụng, đều có REST API. Xem `/docs` trên máy chủ.

### Nâng cấp từ 0.1
- Cơ sở dữ liệu được cập nhật khi `waf-api` khởi động. Sao lưu trước khi nâng cấp.
- Nâng `waf-api` trước, sau đó tới các gateway.
- Sự kiện báo nhầm không còn tạo quy tắc cho phép cả request mà tạo ngoại lệ hẹp hơn. Quy tắc cũ vẫn chạy như trước.

## 0.1.0

Bản đầu tiên: engine phát hiện tấn công, gateway, API quản trị, giao diện cho nền tảng, đại lý và khách hàng, ứng dụng máy tính và điện thoại.
