# Bảng mô tả nguồn dữ liệu tuần 1

**Bộ dữ liệu giả lập đang dùng là Synthetic V2 (phiên bản 2.0).** Em sinh dữ liệu tài sản và finding từ các mã CVE công khai, với seed 42 và ngày quan sát 25/12/2026.

Mã `soc-week1-v1` trong manifest chỉ định danh bản chốt dữ liệu nguồn. Bản này gồm 6 tệp từ 4 nguồn công khai với 781.551 bản ghi. Các khoảng ngày dưới đây là giá trị nhỏ nhất và lớn nhất quan sát được theo cột thời gian ghi trong bảng.

## Dữ liệu công khai

| Nguồn và số dòng | Một dòng biểu diễn | Cột chính | Khoảng thời gian | Giấy phép và cách sử dụng |
|---|---|---|---|---|
| CISA KEV · 1.867 | Một CVE được đưa vào danh mục | `cveID`, `vendorProject`, `product`, `dateAdded`, `dueDate` | 03/11/2021–23/12/2026 theo ngày thêm vào danh mục | CC0. Ghi nguồn CISA KEV. |
| NVD · 203.947 | Một bản ghi CVE | `id`, `published`, `lastModified`, `vulnStatus`, `metrics` | 28/11/2023–24/12/2026 theo ngày công bố | Tuân theo điều khoản sử dụng và ghi nguồn NIST/NVD. Nội dung của bên thứ ba có thể có điều kiện riêng. |
| FIRST EPSS · 434.025 | Điểm của một CVE trong ngày được chọn | `cve`, `epss`, `percentile`, `score_date` sau xử lý | Chỉ ngày 24/12/2026 | Chưa xác nhận quyền phân phối lại. Dự án ghi nguồn FIRST và không phát tán tệp gốc. |
| UCI Incident Management Process Enriched Event Log · 141.712 | Một lần cập nhật ticket | `number`, `incident_state`, `priority`, `opened_at`, `sys_updated_at`, `resolved_at`, `closed_at` | 29/02/2016–18/02/2017 theo thời điểm cập nhật | CC BY 4.0. Nguồn UCI Machine Learning Repository, bộ 498. Em chuẩn hóa trường và kiểu dữ liệu rồi tổng hợp trạng thái cuối. |

Ba tệp NVD được chọn theo năm trong mã CVE. Nhóm 2024 có 39.393 dòng, nhóm 2025 có 45.781 dòng và nhóm 2026 có 118.773 dòng. Một số CVE mang mã năm 2024 đã được công bố cuối năm 2023. Vì vậy, khi hỏi theo ngày công bố, em lọc trên `published_at`.

Từ 141.712 lượt cập nhật UCI, em tổng hợp được 24.918 ticket. Bảng trạng thái cuối dùng để đếm từng ticket. Dữ liệu lịch sử theo tháng bao phủ từ tháng 2/2016 đến hết tháng 1/2017.

## Dữ liệu giả lập V2

Em dùng `scripts/generate_assets.py` với seed 42 để sinh ba bảng dưới đây. Các dòng này được tính riêng với dữ liệu công khai. Dự án chưa đặt giấy phép riêng cho dữ liệu giả lập. Các trường lấy từ nguồn công khai vẫn theo điều kiện của nguồn tương ứng.

| Bảng và số dòng | Một dòng biểu diễn | Cột chính | Ngày chụp |
|---|---|---|---|
| `dim_pnl` · 5 | Một đơn vị sở hữu | `pnl_id`, `pnl_name` | 25/12/2026 |
| `dim_asset` · 1.000 | Một tài sản thuộc một đơn vị | `asset_id`, `pnl_id`, `scan_status`, `last_scan_date` | 25/12/2026 |
| `fact_findings` · 15.000 | Một cặp tài sản và CVE | `finding_id`, `asset_id`, `cve_id`, `is_kev`, `status`, `due_date`, `is_overdue` | 25/12/2026 |

Ngày đến hạn trong CISA KEV và hạn SLA của từng finding giả lập có ý nghĩa khác nhau. Khi tính quá hạn trên tài sản, em dùng hạn SLA của finding.
