# AccessGuard

[English](README.md) · [Cấu hình và API](docs/reference.md) · [Kết quả đánh giá](docs/evaluation.md) · [Triển khai thử nghiệm](docs/staging.md) · [Đóng góp mã nguồn](CONTRIBUTING.md)

AccessGuard là dự án reverse proxy tầng ứng dụng (L7) và giám sát truy cập. Dự án dùng [balooProxy](https://github.com/41Baloo/balooProxy) để xác minh yêu cầu HTTP và giới hạn tần suất. Bảng quản trị tập hợp quyết định của proxy, kết quả xác thực của ứng dụng và lịch sử thay đổi chính sách.

Ví dụ, một lần đăng nhập có thể tạo hai dòng nhật ký. Proxy ghi `allow` khi chuyển tiếp yêu cầu. Ứng dụng ghi `401` nếu thông tin đăng nhập sai. Xem cả hai dòng giúp người vận hành xác định yêu cầu đã đi đến đâu và cần điều chỉnh chính sách ở lớp nào.

Bản hiện tại dùng để chạy trên máy cá nhân hoặc thử nghiệm trong mạng riêng. Gateway chỉ phục vụ tên miền `localhost`. Dự án có [số liệu phát hiện và chặn nhầm trên nhật ký giả lập](docs/evaluation.md), chưa đo khả năng chịu tải DDoS.

## Chạy thử

Chuẩn bị máy Linux hoặc macOS có Git, Python 3.13 kèm `venv`, Node.js 22 trở lên, npm, Go, curl và OpenSSL. Lần cài đầu cần kết nối Internet để tải thư viện và mã nguồn gateway. Chạy bằng tài khoản người dùng thông thường.

```sh
git clone https://github.com/huzgnm/kemshield.git
cd kemshield
sh scripts/setup.sh
python3 scripts/lab.py
```

Khi trình khởi chạy in ra địa chỉ, mở [bảng quản trị](http://127.0.0.1:8765/). Bản cài mới trên máy cá nhân cấp sẵn quyền quản trị mà không yêu cầu mật khẩu. **Chỉ truy cập trên máy đang chạy lab. Không mở hoặc chuyển tiếp cổng quản trị này ra mạng.**

Mở cửa sổ dòng lệnh thứ hai tại thư mục gốc của dự án và chạy hai lệnh sau.

```sh
curl -fsS http://127.0.0.1:8765/api/health
curl -fsSL --cookie '' --cacert .runtime/edge/server.crt https://localhost:18443/
```

Lệnh đầu trả về `{"ready":true}`. Lệnh thứ hai kiểm tra chứng thư của lab, nhận cookie và đi theo chuyển hướng của gateway. Khi yêu cầu đến ứng dụng mẫu, nội dung HTML có dòng **Đã đến máy chủ ứng dụng.**

Trên bảng quản trị, chọn **Thực tế**, sau đó mở **Sự kiện**. Sau vài giây, danh sách sẽ có sự kiện `GET /` từ nguồn `proxy` cho website `localhost`. Bước xác minh và bước chuyển tiếp có thể xuất hiện ở hai dòng riêng.

Nhấn `Ctrl+C` tại cửa sổ đầu để dừng API, gateway và ứng dụng mẫu. Lần sau chỉ cần chạy `python3 scripts/lab.py`.

## Đường đi của yêu cầu

| Dịch vụ | Địa chỉ trên máy | Vai trò |
| --- | --- | --- |
| Gateway HTTPS | `https://localhost:18443` | Kiểm tra chính sách IP, áp dụng quy tắc của balooProxy và chuyển tiếp yêu cầu hợp lệ |
| Cổng HTTP | `127.0.0.1:18081` | Cổng phụ của gateway. Các ví dụ trong tài liệu dùng HTTPS |
| Ứng dụng mẫu | `127.0.0.1:18082` | Trả về trang xác nhận yêu cầu đã tới máy chủ ứng dụng |
| Bảng quản trị và API | `http://127.0.0.1:8765` | Phục vụ giao diện React, tiếp nhận sự kiện và quản lý chính sách |

Gateway ghi quyết định vào `.runtime/edge/traffic.jsonl`. Dịch vụ FastAPI đọc từng dòng đã ghi xong, tính điểm rủi ro và lưu kết quả vào SQLite. Dịch vụ này cũng ghi danh sách IP đang bị chặn vào `.runtime/edge/policy.json`. Gateway đọc lại tệp khoảng một lần mỗi giây. Khi thay đổi chính sách, người vận hành không cần khởi động lại gateway.

[Kịch bản dựng gateway](gateway/prepare.py) kiểm tra mã SHA-256 của [balooProxy tại phiên bản 4d4f128](https://github.com/41Baloo/balooProxy/tree/4d4f12823075ddf92df3432ea39917bbfd2d5354), áp dụng các thay đổi của AccessGuard rồi biên dịch cùng [phần tích hợp viết bằng Go](gateway/kem.go). Mã nguồn tải về và tệp thực thi nằm trong `.runtime/`.

## Đọc số liệu

| Chế độ | Nguồn dữ liệu | Tác dụng của chính sách |
| --- | --- | --- |
| **Mô phỏng** | Số liệu tổng hợp và 100 dòng sự kiện mẫu được tạo riêng | Chỉ thay đổi các dòng mẫu phù hợp. Biểu đồ tổng hợp giữ nguyên. Chế độ này không tạo lưu lượng mạng |
| **Thực tế** | Quyết định của gateway và các bản ghi do agent gửi đến | Áp dụng tại gateway của lab và các ứng dụng có tích hợp API |

Bảng quản trị cập nhật khoảng 2,5 giây một lần. Mỗi khoảng quan sát 5, 15 hoặc 60 phút được chia thành 60 phần bằng nhau. Các thẻ tổng hợp đếm toàn bộ sự kiện trong khoảng đã chọn. Bảng sự kiện và phần phân tích rủi ro dùng tối đa 100 bản ghi mới nhất. Thời gian hiển thị theo múi giờ của trình duyệt.

Bản đồ thống kê các lượt bị chặn có kèm mã quốc gia. Yêu cầu từ máy cá nhân thường không có thông tin này. Bộ lọc website chỉ thay đổi dữ liệu hiển thị. Chính sách và bộ đếm theo IP vẫn áp dụng chung cho các website.

## Nhập một sự kiện ứng dụng

Khi lab đang chạy, tạo tệp mẫu có một dòng và dùng agent gửi bản ghi đến API cục bộ. Địa chỉ IP trong ví dụ chỉ là một trường dữ liệu.

```sh
printf '%s\n' '{"ip":"192.0.2.20","method":"POST","path":"/login","user":"sample","status":200,"decision":"allow","country":"VN"}' > .runtime/example.jsonl
export KEM_AGENT_TOKEN="$(cat .runtime/agent.key)"
backend/.venv/bin/python agent/collect.py app .runtime/example.jsonl --site portal.example --checkpoint .runtime/example.offset
```

Lần đầu, agent in ra `{'received': 1}`. Trong **Thực tế**, lọc theo `portal.example` và tìm sự kiện `POST /login`. Chạy lại riêng lệnh thu thập để kiểm tra. Agent sẽ bỏ qua dòng mà API đã xác nhận nhờ vị trí đọc lưu trong tệp `.offset`.

Agent còn hỗ trợ nhật ký truy cập Nginx và một số thông báo xác thực của sshd. Thêm `--follow` để đọc liên tục và dùng tệp lưu vị trí riêng cho từng nguồn. Xem [định dạng sự kiện và API của agent](docs/reference.md#event-ingestion) trước khi nhập nhật ký thật.

## Chính sách truy cập

Mở **Chính sách**, chọn **Thêm chính sách**, nhập đối tượng, lý do và thời hạn từ 1 đến 1.440 phút. Giá trị mặc định là 15 phút. **Nhật ký kiểm toán** ghi lại thời điểm thêm, gỡ và hết hạn của chính sách.

| Chính sách | Tác dụng trong chế độ Thực tế |
| --- | --- |
| Chặn IP (`ip`) | Gateway trả về HTTP 403 cho địa chỉ này. API quyết định truy cập cũng từ chối IP đó |
| Khóa tài khoản (`account`) | Ứng dụng gọi API có thể từ chối lần đăng nhập mới của tài khoản. Phiên đã đăng nhập vẫn hoạt động |
| IP tin cậy (`trust`) | API cho phép IP này kể cả khi tài khoản đang bị khóa. Bộ luật tự động bỏ qua IP tin cậy. balooProxy vẫn áp dụng các quy tắc riêng |

Tự động chặn **mặc định tắt**. Bật trong **Cài đặt** sau khi xem [chi tiết bộ luật](docs/reference.md#rules-and-scoring). Bộ luật nhận diện dò mật khẩu, rải mật khẩu, tấn công phân tán, nhồi thông tin đăng nhập, dò quét đường dẫn, SQL Injection, XSS, path traversal, vượt tần suất và dò trang quản trị. Mỗi lần tái phạm trong 7 ngày, thời hạn chặn tăng gấp đôi từ 15 phút, tối đa 24 giờ.

Khóa tài khoản tự động chỉ chặn đăng nhập từ IP lạ. Chủ tài khoản vẫn vào được từ địa chỉ đã đăng nhập thành công ít nhất 12 giờ trước đó, nên kẻ tấn công không thể cố tình nhập sai để khóa người khác. Khóa do quản trị viên đặt thì áp dụng ở mọi nơi. Vai trò `viewer` được gỡ chặn nhưng không được thêm chính sách hoặc sửa bộ luật.

Isolation Forest học từ 8.000 cửa sổ hoạt động bình thường. Điểm bất thường không biểu thị xác suất tấn công và không tự chặn. Hệ thống chỉ chặn khi điểm này đi kèm IP lạ và ít nhất một dấu hiệu khác của tài khoản (quốc gia lạ hoặc vừa đoán sai từ 3 lần).

## Cấu hình và vận hành

Trình khởi chạy tạo khóa agent và dùng SQLite tại `.runtime/kem.db`. Bước cài đặt tạo chứng thư tự ký và tệp cấu hình gateway. Chạy lại bước này giữ nguyên chứng thư và cấu hình đang có.

- [Cấu hình và API](docs/reference.md) trình bày biến môi trường, PostgreSQL, cảnh báo, định dạng sự kiện, các API và cách xử lý lỗi thường gặp.
- [Môi trường thử nghiệm riêng](docs/staging.md) mô tả sơ đồ hai máy, vai trò người dùng, dịch vụ systemd và điều kiện để chạy cổng nhân viên mẫu.
- [Hướng dẫn đóng góp](CONTRIBUTING.md) giới thiệu cấu trúc mã nguồn, quy trình phát triển và cách kiểm tra thay đổi.

Khi hàng đợi đầy, gateway có thể bỏ sót sự kiện. Sự kiện trong cơ sở dữ liệu tự xóa sau 30 ngày (`KEM_RETENTION_DAYS`), tệp sự kiện của gateway xoay vòng ở 64 MB. Trước khi dùng dữ liệu thật, cần xác định ai có quyền xem địa chỉ IP, tên tài khoản, đường dẫn và thời gian lưu các trường này. Trên Linux có thể chạy [agent/enforce.py](agent/enforce.py) để đưa danh sách chặn vào nftables. Dự án không khóa tài khoản hệ thống hoặc bảo vệ đường truyền khi băng thông đã bão hòa.

## Trình diễn với công ty giả lập

`evaluation/live.py` ghi nhật ký của 50 nhân viên cùng các đợt tấn công theo thời gian thực. Công cụ chỉ ghi tệp, không gửi lưu lượng mạng. Khi lab đang chạy và đã bật tự động chặn, mở bốn cửa sổ dòng lệnh, mỗi cửa sổ đặt `KEM_AGENT_TOKEN` như trên.

```sh
backend/.venv/bin/python agent/collect.py nginx .runtime/live/access.log --follow
backend/.venv/bin/python agent/collect.py ssh .runtime/live/auth.log --follow
backend/.venv/bin/python agent/collect.py app .runtime/live/portal.jsonl --follow
backend/.venv/bin/python evaluation/live.py .runtime/live --minutes 6
```

[compose.yaml](compose.yaml) chạy cùng kịch bản với PostgreSQL trong Docker. Xem lệnh ở đầu tệp.

## Kiểm thử

Sau khi cài đặt, chạy kiểm thử backend và biên dịch lại bảng quản trị.

```sh
backend/.venv/bin/python -m pytest -q backend/tests
npm --prefix dashboard run build
```

Khi lab đang chạy và máy đã cài Google Chrome, kiểm tra giao diện bằng lệnh sau.

```sh
(cd dashboard && node smoke.mjs)
```

Bài kiểm tra bao gồm bố cục máy tính và điện thoại, điều hướng, tìm sự kiện, tạo và gỡ một chính sách mô phỏng.

## Giấy phép

AccessGuard được phát hành theo [GNU General Public License phiên bản 3](LICENSE). Xem [NOTICE.md](NOTICE.md) để biết phiên bản mã nguồn gốc, những thay đổi của dự án và thông tin về các thành phần bên thứ ba.
