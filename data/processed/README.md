# Dữ liệu đã xử lý

`scripts/transform_data.py` chuẩn hóa các nguồn công khai thành sáu bảng Parquet.

| Bảng | Một dòng biểu diễn |
|---|---|
| dim_cve | Một mã CVE trong tập hợp các nguồn lỗ hổng |
| fact_nvd | Một bản ghi CVE của NVD |
| fact_kev | Một CVE có trong danh mục KEV |
| fact_epss | Điểm EPSS của một CVE tại ngày chốt |
| fact_ticket_events | Một lần cập nhật ticket |
| fact_tickets | Một ticket ở trạng thái cuối ghi nhận |

Khi hỏi số ticket, đếm ticket thay vì lượt cập nhật. Để xem trạng thái cuối tháng, dùng view lịch sử `v_ticket_snapshot`. View này được kiểm tra riêng và không cộng vào tổng số dòng của chín bảng vật lý.
