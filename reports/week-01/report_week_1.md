# Báo cáo tuần 1 – Hiểu nghiệp vụ và dựng môi trường

22–27/12/2026

## Kết quả tuần này

Em đã dựng kho dữ liệu ClickHouse, xây dựng semantic layer và viết script dựng lại kho từ các tệp nguồn đã chốt. Để kiểm tra, em chạy script trên một container trống rồi đối chiếu số liệu với kho ban đầu. Cả hai lần đều cho kết quả **1.562 finding thuộc KEV đã quá hạn** trên bộ dữ liệu giả lập V2.

## Những việc em đã làm

- **Chuẩn bị dữ liệu.** Em tải dữ liệu từ CISA KEV, NVD, FIRST EPSS và UCI, kiểm tra số dòng và mã kiểm tra SHA-256 rồi chuyển sang Parquet. Em giữ cố định sáu tệp nguồn để có thể so sánh kết quả giữa các lần chạy.
- **Sinh dữ liệu giả lập V2.** Em dùng các mã CVE công khai để tạo 15.000 finding trên danh mục 1.000 tài sản của 5 đơn vị. Em cố định seed 42 và ngày quan sát 25/12/2026. Trong 1.000 tài sản có 850 máy đã được quét.
- **Dựng kho dữ liệu.** Em chạy ClickHouse bằng Docker, nạp 9 bảng và tạo một view để xem trạng thái ticket theo từng tháng. Em cấu hình tài khoản chỉ đọc cho phần truy vấn, giới hạn 10 giây và 1.000 dòng kết quả.
- **Xây dựng semantic layer.** Em định nghĩa đối tượng cần đếm, cách tính, thuộc tính và quan hệ giữa các bảng bằng YAML. Em viết phần kiểm tra yêu cầu, sinh SQL có tham số và thực thi trên ClickHouse. Ở tuần này, em tự chuyển câu hỏi thành yêu cầu có cấu trúc. Phần để mô hình tự hiểu câu hỏi sẽ được đo riêng.

## Em kiểm tra câu trả lời như thế nào?

> Tại ngày 25/12/2026, có bao nhiêu finding vừa thuộc danh mục KEV vừa quá hạn xử lý?

Em chọn fact `findings` vì mỗi dòng là một cặp tài sản và CVE. Một CVE xuất hiện trên ba máy có thể cần xử lý trên cả ba máy. Vì vậy, em dùng measure `finding_count` để đếm từng dòng thỏa điều kiện.

Em lọc đồng thời `is_kev = true` và `is_overdue = true`. Hạn xử lý được tính từ ngày phát hiện cộng thời gian SLA theo mức độ nghiêm trọng. Em chỉ tính những finding còn mở hoặc đang xử lý và có hạn trước ngày 25/12. Nếu thiếu SLA, em giữ trạng thái quá hạn là chưa xác định.

Em bỏ riêng điều kiện KEV để kiểm tra mức chênh lệch. Có thể đối chiếu trực tiếp hai phép đếm trong ClickHouse như sau.

```sql
SELECT
    countIf(is_overdue = 1 AND is_kev = 1) AS overdue_kev,
    countIf(is_overdue = 1) AS all_overdue
FROM soc_warehouse.fact_findings
WHERE snapshot_date = '2026-12-25'
```

| Phạm vi đếm | Kết quả |
|---|---:|
| Quá hạn và thuộc KEV | 1.562 |
| Tất cả finding quá hạn | 6.455 |

Nếu quên điều kiện KEV, câu trả lời sẽ dư 4.893 finding dù truy vấn vẫn chạy. Em chỉ kết luận trên dữ liệu đã ghi nhận vì còn 150 tài sản chưa quét và 525 finding chưa xác định được tình trạng quá hạn.

## Những điều em rút ra

Khi đọc bài “Semantic Layers for Reliable LLM-Powered Data Analytics”, em chú ý đến lỗi cộng dồn số liệu tồn kho qua nhiều ngày. Trong dữ liệu SOC cũng có vấn đề tương tự. Một ticket có thể được cập nhật nhiều lần. Nếu hỏi cuối tháng 5/2016 còn bao nhiêu ticket đang mở, em phải lấy trạng thái của từng ticket tại cuối tháng đó. Đếm số lần cập nhật hoặc lấy trạng thái cuối cùng trong toàn bộ dữ liệu đều có thể cho kết quả sai.

Em rút ra rằng trước khi trả lời, Copilot cần kiểm tra đúng bảng, đúng cách đếm, đủ bộ lọc và đúng thời điểm. Semantic layer giúp chuẩn hóa những lựa chọn này. Ví dụ KEV cho thấy hệ thống vẫn cần đối chiếu với câu hỏi ban đầu để phát hiện điều kiện bị bỏ sót.

## Kiểm chứng khả năng dựng lại

Từ thư mục gốc của repo, em chạy lệnh dưới đây với sáu tệp nguồn đã chốt, môi trường Python và Docker image có sẵn.

```powershell
python -I -B scripts/rebuild_week1.py --run
```

Script đã sinh lại dữ liệu V2, nạp và xác minh 1.260.943 dòng trên 9 bảng trong kho tạm. Cả 653 kiểm thử đều đạt. Container tạm đã dừng sau khi chạy. Em chưa kiểm chứng việc cài đặt toàn bộ môi trường trên một máy mới.

## Những điểm em muốn trao đổi thêm

1. Nếu một đơn vị mới quét một phần tài sản, người dùng có muốn nhận số liệu trong phạm vi đã quét kèm cảnh báo, hay chỉ nhận thông báo chưa đủ dữ liệu để kết luận?
2. Khi người dùng hỏi “lỗ hổng đang bị khai thác”, có thể dùng KEV làm tiêu chí mặc định trong phạm vi bài nghiên cứu hay cần hỏi lại xem họ muốn biết máy nào có bằng chứng bị khai thác thực tế? Hai cách hiểu này cần dữ liệu khác nhau.


## Sơ đồ kiến trúc và luồng xử lý dữ liệu

```mermaid
flowchart TD
    A["NVD"] --> E["Kiểm tra và chuẩn hóa dữ liệu"]
    B["CISA KEV"] --> E
    C["FIRST EPSS"] --> E
    D["UCI Ticket"] --> E
    E --> F["Dữ liệu đã xử lý"]
    F --> G["Sinh tài sản và finding giả lập"]
    F --> H["ClickHouse"]
    G --> H
    I["Yêu cầu truy vấn có cấu trúc"] --> J["Semantic Layer"]
    J --> K["Kiểm tra và sinh SQL"]
    K --> L["Thực thi truy vấn chỉ đọc"]
    H --> L
    L --> M["Kết quả nghiệp vụ SOC"]
```
