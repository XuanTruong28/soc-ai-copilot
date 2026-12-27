# Synthetic V2

`scripts/generate_assets.py` dùng cấu hình từ `configs/synthetic.example.yaml` khi dựng lại kho. Seed 42 và ngày quan sát 25/12/2026 được cố định để so sánh giữa các lần chạy.

| Bảng | Một dòng biểu diễn |
|---|---|
| dim_pnl | Một đơn vị sở hữu |
| dim_asset | Một tài sản cùng trạng thái quét và đơn vị sở hữu |
| fact_findings | Một cặp tài sản và CVE |

Để kiểm tra số finding quá hạn thuộc KEV, đối chiếu hai cờ `is_kev` và `is_overdue` với phép đếm độc lập dựa trên trạng thái, hạn SLA và danh mục KEV. Tách riêng tài sản chưa quét và finding chưa xác định hạn. Các tệp Parquet nằm trong thư mục con `v2/` trên máy chạy.
