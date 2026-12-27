# Dữ liệu và cách kiểm chứng

Để xem kết quả lần kiểm tra gần nhất, mở [validation_summary.json](validation_summary.json). Báo cáo ghi commit được kiểm tra, thời điểm UTC, số dòng đọc từ từng nguồn, số dòng Parquet và ClickHouse, các phép đếm nghiệp vụ và kết quả kiểm thử. Tổng số dòng của kho gồm cả bảng dẫn xuất nên không dùng để suy ra số bản ghi nguồn.

## Hai phiên bản dữ liệu

- `soc-week1-v1` là mã bản chốt 6 tệp nguồn trong [manifest.json](manifest.json). Mỗi tệp phải khớp đường dẫn, số byte và SHA-256. Ba tệp NVD được chia theo năm của mã CVE.
- Synthetic V2 là dữ liệu tài sản và finding sinh bằng seed 42 tại ngày 25/12/2026. Xem [bảng đã xử lý](processed/README.md) và [bảng giả lập](synthetic/README.md).

## Chuẩn bị nguồn trên máy mới

Dùng Python 3.12 tại thư mục gốc. Với bản sao đã chốt trên ổ riêng, thay đường dẫn mẫu bằng thư mục chứa bốn thư mục con `cisa_kev`, `nvd`, `epss`, `uci`.

```powershell
python -I -B scripts/download_data.py --from-dir ".\snapshot\raw"
```

Nếu chưa có bản sao, chạy `python -I -B scripts/download_data.py` để thử tải các tệp còn thiếu. Script chỉ nhận tệp trùng khớp từng byte theo manifest. Tệp NVD và KEV có thể thay đổi. Nếu nguồn công khai không còn đúng phiên bản, cần khôi phục bản lưu hợp lệ. Không sửa checksum để chấp nhận dữ liệu mới.

## Kiểm tra và dựng lại

Sau khi cài thư viện và chuẩn bị Docker theo [hướng dẫn vận hành](../docs/RUNBOOK.md), chạy các lệnh sau từ thư mục gốc. Dừng nếu có lỗi.

```powershell
python -I -B scripts/download_data.py --check
python -I -B scripts/validate_data.py
python -I -B scripts/rebuild_week1.py --run
```

Lệnh đầu kiểm tra ngoại tuyến. Lệnh thứ hai đọc và kiểm tra dữ liệu nguồn. Lệnh cuối dựng kho tạm và chạy kiểm thử. Báo cáo JSON ghi nhận lần đối chiếu kho đang chạy, không chứng nhận cài đặt trên máy mới.

Nguồn gồm [CISA KEV](https://github.com/cisagov/kev-data), [NVD](https://nvd.nist.gov/vuln/data-feeds), [FIRST EPSS](https://www.first.org/epss/data) do Empirical Security tạo điểm và [UCI Incident Log](https://archive.ics.uci.edu/dataset/498/incident+management+process+enriched+event+log). Tệp nguồn, Parquet và thông tin đăng nhập được giữ ngoài Git. Xem [bảng mô tả nguồn](../reports/week-01/data_sources.md) để biết phạm vi thời gian và điều kiện sử dụng.
