# Kiểm chứng độc lập bản sửa tuần 1

Dùng bản clone riêng của nhánh feature/week1-mentor-fixes. Ghi lại git rev-parse HEAD, hệ điều hành và phiên bản Docker. Cần Ubuntu hoặc WSL, Python 3.12 có venv, Docker Linux amd64, mạng tải gói, EPSS và image.

Chạy từ thư mục gốc của bản clone mới. Không dùng kho cũ. Script dựng kho tạm và xóa container tạm khi kết thúc. Nếu thiếu dữ liệu, dừng và ghi lỗi thay vì thay EPSS bằng ngày khác.

~~~bash
set -e
python3.12 -m venv .venv-wsl
.venv-wsl/bin/python -m pip install -r requirements.txt
.venv-wsl/bin/python -m pip check
.venv-wsl/bin/python -I -B scripts/download_data.py
IMAGE='clickhouse/clickhouse-server@sha256:30aaf1793584875cc525690af0bb7c8efe96523fc1346e03a29fd9345e1a292d'
docker pull --platform linux/amd64 "$IMAGE"
.venv-wsl/bin/python -I -B scripts/rebuild_week1.py
.venv-wsl/bin/python -I -B scripts/rebuild_week1.py --run --image "$IMAGE"
~~~

Đối chiếu 682 test thực chạy (504 unit, 178 integration), không skip. Mốc 25/12/2026 có 15.000 phát hiện, 8.324 CVE khác nhau, 6.524 quá hạn, 1.512 quá hạn thuộc KEV và 525 chưa xác định quá hạn. Báo cáo đã nộp và validation_summary cũ là bằng chứng lịch sử. Số mới dùng CVSS Primary trước phiên bản và sinh lại dữ liệu giả lập.

Kiểm tra so khớp không phân biệt hoa thường, giá trị không tồn tại, grain theo tháng và chẩn đoán cần hỏi lại. Gửi lại mã commit, kết quả và bước lỗi nếu có. Không gửi mật khẩu hay file .env. Xem thêm [RUNBOOK](RUNBOOK.md).


## Synthetic configuration

Current template SHA-256 is 7af79aeeaa282104e528cf296e05f64153c3677cf12d3bdc4390c82979be0f8a. Only a comment changed. Earlier evidence retains its original input digest. Use the template from this checkout for independent verification.

## Bộ câu hỏi và kiểm chứng tuần 2

Bộ câu hỏi v1.1 gồm 40 ý với 80 cách diễn đạt. Trên máy phát triển,
28 truy vấn SQL khớp đáp án trong cả hai lượt, tổng cộng 56/56 lần.

- [Hướng dẫn chạy lại SQL](week2_benchmark_verification.md)
- [Log chạy trên máy phát triển](../artifacts/week-02/benchmark_rerun_verified.json)
- [Báo cáo tuần 2](../reports/week-02/report_week_2.md)
- [Excel để ghi nhận xét](../reports/week-02/SOC_Week2_Benchmark_v1_1_Review.xlsx)

Bộ bàn giao đang chờ kiểm chứng độc lập và nhận xét. Kết quả trên máy
phát triển không xác nhận hai tiêu chí này đã hoàn thành.


## Tự kiểm SQL trên kho dựng mới

Ngày 02/01/2027, kho được dựng lại cách ly từ nguồn đóng băng và 28 SQL chuẩn đều khớp đáp án trong hai lượt (56/56). Container tạm được xóa, active-week2.json không đổi. Lượt này dùng lại môi trường Python hiện có trên máy phát triển, chưa phải kiểm chứng độc lập. Xem [log dựng kho mới](../artifacts/week-02/clean_reproduction.json) và [hướng dẫn](week2_benchmark_verification.md).
