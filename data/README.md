# Dữ liệu và cách kiểm chứng

Để xem kết quả lần kiểm tra gần nhất, mở [validation_summary.json](validation_summary.json). Báo cáo ghi commit được kiểm tra, thời điểm UTC, số dòng đọc từ từng nguồn, số dòng Parquet và ClickHouse, các phép đếm nghiệp vụ và kết quả kiểm thử. Tổng số dòng của kho gồm cả bảng dẫn xuất nên không dùng để suy ra số bản ghi nguồn.

## Hai phiên bản dữ liệu

- `soc-week1-v1` là mã bản chốt 6 tệp nguồn trong [manifest.json](manifest.json). Mỗi tệp phải khớp đường dẫn, số byte và SHA-256. Ba tệp NVD được chia theo năm của mã CVE.
- Synthetic V2 là dữ liệu tài sản và finding sinh bằng seed 42 tại ngày 25/12/2026. Xem [bảng đã xử lý](processed/README.md) và [bảng giả lập](synthetic/README.md).

## Chuẩn bị nguồn trên máy mới

Repo lưu nguyên bản năm tệp đã chốt trong `data/raw/`. EPSS được lấy trực tiếp từ nhà cung cấp. Sau khi clone, chạy lệnh sau tại thư mục gốc bằng Python 3.12.

```powershell
python -I -B scripts/download_data.py
```

Script xác minh năm tệp có sẵn và thử tải EPSS ngày 24/12/2026. Nếu không khớp SHA-256, dừng và kiểm tra lại bản lưu hợp lệ của ngày đó. Không thay bằng điểm hiện tại hay sửa manifest.

## Ghi nguồn

- CISA Known Exploited Vulnerabilities Catalog, [CC0](https://github.com/cisagov/kev-data/blob/develop/LICENSE).
- NIST National Vulnerability Database, các tệp CVE 2024–2026. This product uses data from the NVD API but is not endorsed or certified by the NVD. Nội dung từ bên thứ ba giữ điều kiện sử dụng tương ứng.
- Claudio Amaral, Marcelo Fantinato và Sarajane Peres, [Incident management process enriched event log](https://doi.org/10.24432/C57S4H), UCI Machine Learning Repository, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Tệp ZIP được giữ nguyên.

## Kiểm tra và dựng lại

Sau khi cài thư viện và chuẩn bị Docker theo [hướng dẫn vận hành](../docs/RUNBOOK.md), chạy các lệnh sau từ thư mục gốc. Dừng nếu có lỗi.

```powershell
python -I -B scripts/download_data.py --check
python -I -B scripts/validate_data.py
python -I -B scripts/rebuild_week1.py --run
```

Lệnh đầu kiểm tra ngoại tuyến. Lệnh thứ hai đọc và kiểm tra dữ liệu nguồn. Lệnh cuối dựng kho tạm và chạy kiểm thử. Báo cáo JSON ghi nhận lần đối chiếu kho đang chạy, không chứng nhận cài đặt trên máy mới.

Nguồn gồm [CISA KEV](https://github.com/cisagov/kev-data), [NVD](https://nvd.nist.gov/vuln/data-feeds), [FIRST EPSS](https://www.first.org/epss/data) do Empirical Security tạo điểm và [UCI Incident Log](https://archive.ics.uci.edu/dataset/498/incident+management+process+enriched+event+log). Tệp EPSS, Parquet và thông tin đăng nhập được giữ ngoài Git. Xem [bảng mô tả nguồn](../reports/week-01/data_sources.md) để biết phạm vi thời gian và điều kiện sử dụng.
