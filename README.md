# AccessGuard

[English](README.en.md) · [Cấu hình và API](docs/reference.md) · [Kết quả đánh giá](docs/evaluation.md) · [Triển khai trên máy chủ](docs/staging.md) · [Đóng góp](CONTRIBUTING.md)

AccessGuard là tường lửa ứng dụng web (WAF) kèm hệ thống phát hiện truy cập bất thường cho doanh nghiệp. Gateway đứng trước website, chặn yêu cầu tấn công rồi mới chuyển tiếp tới máy chủ ứng dụng. Bộ phân tích đọc thêm nhật ký nginx, SSH và ứng dụng để tìm hành vi dò mật khẩu, chiếm tài khoản.

Đây là đồ án tốt nghiệp ngành Công nghệ thông tin, Trường Đại học Đại Nam.

![Trang thống kê của AccessGuard với dữ liệu mô phỏng](docs/images/overview.png)

## Tính năng

- **Nhận diện 17 loại tấn công:** SQL Injection, XSS, chèn lệnh, vượt thư mục, Log4Shell, XXE, SSRF, tải tệp nguy hiểm, công cụ quét và nhiều loại khác. Mỗi loại chọn được Tắt, Chỉ ghi nhận, Cân bằng hoặc Nghiêm ngặt.
- **Chống HTTP Flood:** giới hạn theo số yêu cầu, số lần tấn công và số lỗi 403, 404 của từng IP.
- **Chống bot:** xác minh trình duyệt bằng JavaScript hoặc captcha.
- **Luật tùy chỉnh:** cho qua, chặn hoặc xác minh theo IP, quốc gia, đường dẫn, tham số, User-Agent, trang giới thiệu và phương thức.
- **Phát hiện hành vi đăng nhập bất thường:** 10 luật cửa sổ trượt kết hợp Isolation Forest.
- **Quản lý nhiều website:** thêm tên miền và IP:port của backend, chứng chỉ HTTPS được cấp tự động.
- **Thống kê thời gian thực:** lưu lượng, vị trí truy cập trên bản đồ 3D, IP tấn công, nhật ký kiểm toán, cảnh báo Telegram và email.

| Bật, tắt từng loại tấn công | Luật tùy chỉnh và danh sách IP |
| --- | --- |
| ![Chọn chế độ cho từng loại tấn công](docs/images/modules.png) | ![Luật tùy chỉnh và danh sách IP](docs/images/rules.png) |

## Kiến trúc

```mermaid
flowchart LR
    K[Khách truy cập] --> N[nginx<br>HTTPS] --> G[Gateway Go]
    G -->|hợp lệ| W[Website của doanh nghiệp]
    G -->|bị chặn| X[403]
    G -->|sự kiện| A[API FastAPI]
    L[Nhật ký nginx, SSH, ứng dụng] -->|agent| A
    A -->|luật, danh sách chặn| G
    A <--> D[(PostgreSQL)]
    Q[Bảng quản trị React] <--> A
```

Gateway xét mỗi yêu cầu theo thứ tự: IP đang bị chặn, luật tùy chỉnh, mẫu tấn công, giới hạn tần suất, xác minh trình duyệt. Thay đổi trên bảng quản trị có hiệu lực sau khoảng một giây, không cần khởi động lại.

| Thành phần | Công nghệ |
| --- | --- |
| [Gateway](gateway/) | Go, phát triển từ [balooProxy](https://github.com/41Baloo/balooProxy) của 41Baloo |
| [API và bộ phát hiện](backend/accessguard/) | Python, FastAPI, SQLAlchemy, scikit-learn |
| [Bảng quản trị](dashboard/) | React, TypeScript, Vite |
| Cơ sở dữ liệu | PostgreSQL 17 trên máy chủ, SQLite khi chạy trên máy cá nhân |

## Phần kế thừa và phần tự phát triển

Gateway không viết từ đầu mà phát triển tiếp từ [balooProxy](https://github.com/41Baloo/balooProxy), dự án mã nguồn mở của 41Baloo, giấy phép GPL-3.0. Mã gốc nằm trong [gateway/balooProxy](gateway/balooProxy/).

| Kế thừa từ balooProxy | Phần thêm trong đồ án |
| --- | --- |
| Máy chủ proxy ngược, xử lý HTTPS | 17 nhóm mẫu tấn công và giới hạn tần suất theo IP ([shield.go](gateway/shield.go)) |
| Xác minh trình duyệt bằng cookie, JavaScript, captcha | Quản lý nhiều website và luật tùy chỉnh ([sites.go](gateway/sites.go)) |
| Nhận diện dấu vân tay TLS và bot | Chặn theo chính sách, gửi sự kiện về bộ phân tích ([kem.go](gateway/kem.go)) |
| Bộ đếm yêu cầu và cấp độ chống tấn công | Bộ phát hiện bằng luật và Isolation Forest, API, bảng quản trị, agent, bộ dữ liệu đánh giá |

Các dòng đã sửa trong mã gốc nằm ở một commit riêng, ngay sau commit đưa balooProxy vào. Chi tiết trong [NOTICE.md](NOTICE.md#gateway).

## Kết quả đo

Đo trên nhật ký giả lập của 50 nhân viên với 480 kịch bản tấn công. Kết quả trên hệ thống thật có thể khác.

| | Precision | Recall | F1 | Kịch bản phát hiện |
| --- | ---: | ---: | ---: | ---: |
| AccessGuard | 99,94% | 96,22% | 98,04% | 463/480 |
| Fail2ban 1.1.0 | 87,62% | 5,59% | 10,50% | 176/480 |

Số liệu này đo bộ phân tích nhật ký, chưa bao gồm 17 mẫu tấn công của gateway. Khả năng chịu tải DDoS chưa được đo. Xem [cách đo và kết quả đầy đủ](docs/evaluation.md).

## Chạy thử trên máy

Cần Linux hoặc macOS có Git, Python 3.13 kèm `venv`, Node.js 22 trở lên, Go, curl và OpenSSL.

```sh
git clone https://github.com/huzgnm/accessguard.git
cd accessguard
sh scripts/setup.sh
python3 scripts/lab.py
```

Mở [bảng quản trị](http://127.0.0.1:8765/). Bản chạy trên máy cấp sẵn quyền quản trị, không hỏi mật khẩu. **Không mở cổng này ra mạng.** Nhấn `Ctrl+C` để dừng.

Chế độ **Mô phỏng** hiển thị số liệu mẫu. Để thử chặn tấn công thật:

1. Chọn **Thực tế**, mở **Website**, thêm `shop.example.com` với backend `127.0.0.1:18082` (trang mẫu có sẵn).
2. Gửi một yêu cầu bình thường và một yêu cầu SQL Injection:

```sh
curl -H 'Host: shop.example.com' -H 'X-Real-IP: 192.0.2.10' http://127.0.0.1:18080/
curl -H 'Host: shop.example.com' -H 'X-Real-IP: 192.0.2.10' "http://127.0.0.1:18080/?id=1'%20OR%20'1'='1"
```

Lệnh đầu nhận trang mẫu. Lệnh sau nhận mã 403 và xuất hiện trong **Tấn công** sau vài giây.

## Kiểm thử

```sh
backend/.venv/bin/python -m pytest -q backend/tests   # API, bộ phát hiện
scripts/test-gateway.sh                               # nhận diện tấn công của gateway
npm --prefix dashboard run build                      # kiểm tra kiểu và biên dịch giao diện
(cd dashboard && node smoke.mjs)                      # bật tắt từng công tắc bằng Chrome, cần lab đang chạy
```

## Giới hạn

- Gateway kiểm tra 32 KB đầu của nội dung gửi lên. Tấn công nằm sau đoạn này không bị phát hiện.
- Nhận diện dựa trên mẫu nên có thể bỏ sót biến thể mới hoặc chặn nhầm. Nên chạy Chỉ ghi nhận trước khi chặn trên website thật.
- Tự động chặn theo hành vi đăng nhập mặc định tắt.
- Chưa có cơ chế nhiều gateway chạy song song. Dự án không chống được tấn công làm nghẽn đường truyền.

## Giấy phép

[GNU GPL phiên bản 3](LICENSE). Nguồn gốc balooProxy, dữ liệu bản đồ và phông chữ được ghi trong [NOTICE.md](NOTICE.md).
