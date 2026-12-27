# Kết quả đánh giá

[Tiếng Việt](../README.md) · [Bộ luật](reference.md#rules-and-scoring)

Số liệu đo ngày 23/12/2026 trên Apple M4, Python 3.13, bằng nhật ký giả lập. Kết quả trên hệ thống thật có thể khác.

## Dữ liệu

[generate.py](../evaluation/generate.py) mô phỏng 50 nhân viên thuộc 4 vai trò trong 21 ngày làm việc. 14 ngày đầu chỉ có lưu lượng bình thường. 7 ngày sau dùng hạt giống và thói quen khác, có 96 kịch bản tấn công thuộc 12 loại và các tình huống hợp lệ nhưng khác thường: công tác xa, quên mật khẩu, làm đêm, đổi mạng ở nhà, tải báo cáo cuối tháng. Mỗi bộ có khoảng 154.000 sự kiện học và 110.000 sự kiện đánh giá, ghi theo đúng định dạng nginx, sshd và nhật ký đăng nhập của cổng thông tin.

Nhãn lấy từ nhật ký của công cụ tấn công: sự kiện có IP và thời điểm nằm trong một kịch bản là "tấn công", còn lại là "bình thường".

Bộ luật và mô hình được chỉnh trên hạt giống 1 và 2. Các số liệu dưới đây gộp từ 5 hạt giống 11–15, không dùng khi chỉnh.

## Cách tính

- **Đơn vị quyết định** là một IP trong một cửa sổ 10 phút. Đơn vị là dương tính thật nếu có sự kiện tấn công, được dự đoán dương tính nếu IP bị chặn trong cửa sổ đó.
- **Kịch bản được phát hiện** nếu ít nhất một IP của kịch bản bị chặn trước khi kịch bản kết thúc.
- **Thời gian chặn** tính từ sự kiện đầu tiên của kịch bản đến lần chặn đầu tiên, theo thời gian trong nhật ký.

## So sánh với Fail2ban

Hai hệ thống đọc cùng các tệp nhật ký. [Fail2ban 1.1.0](https://github.com/fail2ban/fail2ban/tree/1.1.0) chạy bằng bộ lọc `sshd` và `nginx-botsearch` gốc, bộ đếm gốc và một jail tùy chỉnh cho nhật ký đăng nhập, với `maxretry=5`, `findtime=10m`, `bantime=15m`. Chỉ phần gọi tường lửa được thay bằng danh sách ghi lại lệnh chặn.

| | Precision | Recall | F1 | FPR | Kịch bản phát hiện |
| --- | ---: | ---: | ---: | ---: | ---: |
| Luật + Isolation Forest | 99,94% | 96,22% | 98,04% | 0,006% | 463/480 (96,5%) |
| Chỉ luật | 100,00% | 95,71% | 97,81% | 0,000% | 440/480 (91,7%) |
| Fail2ban | 87,62% | 5,59% | 10,50% | 0,078% | 176/480 (36,7%) |

| Ma trận nhầm lẫn | TP | FN | FP | TN |
| --- | ---: | ---: | ---: | ---: |
| Luật + Isolation Forest | 6.460 | 254 | 4 | 67.610 |
| Chỉ luật | 6.426 | 288 | 0 | 67.614 |
| Fail2ban | 375 | 6.339 | 53 | 67.561 |

Recall theo đơn vị IP của Fail2ban rất thấp vì hai loại tấn công phân tán chiếm phần lớn số IP, mỗi IP chỉ thử vài lần. Nên đọc cùng cột kịch bản, nơi mỗi loại tấn công có trọng số như nhau. Fail2ban có thể viết thêm bộ lọc cho SQL Injection hoặc tần suất. Phép so sánh này chỉ dùng các jail nêu trên.

Để xem trực tiếp trong terminal: `python evaluation/demo.py`, chọn 96 lần tấn công, đủ 480 lần, hoặc một bộ dữ liệu mới ngẫu nhiên.

Để gửi truy cập thật qua gateway và xem trên trang quản trị: `python evaluation/visit.py <tên miền>`. Chỉ dùng với website của bạn.

## Theo loại tấn công

| Kịch bản (40 lượt mỗi loại) | Hệ thống phát hiện | Chặn trong 30 giây | Lâu nhất | Fail2ban phát hiện |
| --- | ---: | ---: | ---: | ---: |
| Dò mật khẩu cổng thông tin | 40 | 40 | 12 giây | 40 |
| Dò mật khẩu SSH | 40 | 40 | 14 giây | 40 |
| Dò mật khẩu chậm | 40 | 0 | 34 phút | 1 |
| Rải mật khẩu | 40 | 40 | 25 giây | 40 |
| Rải mật khẩu chậm | 40 | 0 | 16 phút | 0 |
| Phân tán vào một tài khoản | 40 | 40 | 20 giây | 0 |
| Nhồi thông tin đăng nhập | 40 | 39 | 31 giây | 0 |
| Dò quét đường dẫn | 40 | 40 | 15 giây | 15 |
| SQL Injection, XSS, traversal | 40 | 40 | 14 giây | 0 |
| Vượt tần suất | 40 | 40 | 9 giây | 0 |
| Chiếm tài khoản | 23 | 9 | 6 phút | 0 |
| Cố tình khóa tài khoản | 40 | 40 | 26 giây | 40 |

Isolation Forest là thành phần duy nhất phát hiện được chiếm tài khoản (23/40 so với 0/40 khi chỉ dùng luật), đổi lại 2 lần chặn nhầm người dùng thật trong 5 tuần đánh giá.

## Đối chiếu chỉ tiêu

| Chỉ tiêu | Kết quả |
| --- | --- |
| Recall ≥ 90% | Đạt, 96,2% (từng hạt giống từ 95,2% đến 96,7%) |
| FPR ≤ 2% | Đạt, 0,006%. Thêm 1,2–1,6% cửa sổ bình thường có cảnh báo nhưng không bị chặn |
| Chặn trong 30 giây | Đạt với 368/480 kịch bản. **Không đạt** với hai loại tấn công chậm và phần lớn lượt chiếm tài khoản |
| Chủ tài khoản vẫn đăng nhập được khi bị cố tình khóa | Đạt, 40/40 |
| ≥ 1.000 sự kiện/giây | Đạt, khoảng 55.600 với SQLite và 34.300 với PostgreSQL 18, đo qua API bằng các lô 1.000 sự kiện |
| Recall cao hơn Fail2ban, FPR không cao hơn | Đạt |

Tấn công chậm cách nhau 2–4 phút mỗi lần thử, nên lần thử thứ năm đến sau 30 giây từ lâu. Không thể chặn sớm hơn mà không chặn cả người gõ sai một hai lần.

## Giới hạn

- Người viết bộ sinh dữ liệu cũng viết bộ luật. Hạt giống khác giúp tránh học thuộc từng sự kiện, không thay được dữ liệu thật.
- IP tấn công không trùng IP nhân viên. Kẻ tấn công ngồi trong mạng văn phòng sẽ được hưởng ngưỡng gấp đôi.
- 17/40 lượt chiếm tài khoản không bị chặn: toàn bộ 16 lượt từ IP trong nước và 1 lượt từ nước ngoài thao tác chậm. Với IP trong nước, hệ thống chỉ cảnh báo vì không phân biệt được với nhân viên đổi mạng.
- Nhật ký phát lại không phản ứng khi bị chặn. Kẻ tấn công thật có thể đổi IP.

## Chạy lại

```sh
cd evaluation
python=../backend/.venv/bin/python
$python evaluate.py --seeds 11 12 13 14 15 --json ../artifacts/evaluation/results.json
$python bench.py
```

Để có cột Fail2ban, tải [mã nguồn 1.1.0](https://github.com/fail2ban/fail2ban/archive/refs/tags/1.1.0.tar.gz), giải nén và thêm `--fail2ban ĐƯỜNG_DẪN`. Dữ liệu sinh ra nằm trong `.runtime/dataset/`. Cùng hạt giống luôn cho cùng dữ liệu. `--fit` tạo lại `baseline.csv` từ hạt giống đầu tiên.
