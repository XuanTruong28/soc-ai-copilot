# Báo cáo tuần 2 – Làm bộ câu hỏi có đáp án

**28/12/2026 – 02/01/2027**
**Bộ câu hỏi v1.1 · Dev24 V3 · Holdout16 V1 · Catalog 2.2G · Excel 3.4C**

## 1. Mục tiêu

Chuẩn bị bộ 40 câu hỏi SOC có đáp án, gồm đếm, danh sách, xếp hạng và nối bảng. Mỗi câu có hai cách diễn đạt, phạm vi đếm và ý nghĩa; trường hợp thiếu dữ liệu hoặc mơ hồ có phản hồi tham chiếu. Bộ câu hỏi phục vụ cải tiến và nghiệm thu, đồng thời chuẩn bị cho hướng nghiên cứu chọn đúng fact khi danh mục lớn dần.

## 2. Công việc và kết quả

| Tập | Số ý | Cách hỏi | Có SQL và kết quả | Thiếu dữ liệu | Cần hỏi lại |
|---|---:|---:|---:|---:|---:|
| Cải tiến | 24 | 48 | 16 | 4 | 4 |
| Nghiệm thu | 16 | 32 | 12 | 2 | 2 |
| **Tổng** | **40** | **80** | **28** | **6** | **6** |

Hai cách hỏi của mỗi ý nằm cùng một tập. Mỗi tập có đủ các dạng câu. Với câu trả lời bằng dữ liệu, bộ nguồn ghi SQL chuẩn, kết quả, phạm vi và ý nghĩa. Các câu hành vi ghi dữ liệu còn thiếu hoặc điểm cần hỏi lại. Năm ca số 0 là D05, D12, D18, T03 và T04; mỗi ca có thêm SQL đối chứng.

Quy tắc chấm xét nguồn, đơn vị đếm, điều kiện lọc, thời gian và kết quả. Trả đúng số nhưng sai phạm vi không được tính đúng hoàn toàn. Câu thiếu dữ liệu cần nêu giới hạn, không suy ra số 0; câu mơ hồ cần hỏi rõ trước khi truy vấn. Chấm truy hồi nguồn được tách khỏi chấm câu trả lời cuối.

Catalog 2.2G có hai tập lồng nhau, 200 và 1.000 fact, không cộng dimension. Trong bộ 1.000 có 10 nguồn local thực thi được, 55 fact tham khảo chỉ có spec và 935 đề xuất. Có 19 dimension và 91 relationship được quản lý riêng. Các nhóm dễ nhầm gồm hiện tại/lịch sử, ticket/lượt cập nhật, finding/CVE và tồn cuối kỳ/phát sinh trong kỳ. Cả 28 câu có SQL đều có nhãn nguồn chính và tập nguồn được chấp nhận.

## 3. Kiểm chứng

| Hạng mục | Kết quả | Phạm vi |
|---|---|---|
| Manifest v1.1 | 3/3 file Dev và 8/8 file nguồn đánh giá khớp checksum | Các file được manifest liệt kê |
| Câu hỏi và Excel | Đủ 40 ý, 80 cách hỏi; khớp nội dung, phạm vi, ý nghĩa và SQL | Đối chiếu với nguồn hiện hành |
| SQL trên kho đang có | 28/28 khớp cả hai lượt, tổng 56/56 | Tài khoản chỉ đọc trên máy phát triển |
| SQL trên kho dựng mới | 28/28 khớp cả hai lượt, tổng 56/56 | Tự kiểm tái lập trong môi trường cách ly |
| Catalog 2.2G | Đủ 200/1.000, bộ 200 nằm trong bộ 1.000, checksum khớp | Ba chế độ uniform, label và aliases |

Lượt dựng mới dùng mã dựng kho tại commit fix tuần 1 `2862005`, sáu nguồn thô đóng băng và image ClickHouse ghim digest. Dữ liệu được tạo lại trong thư mục/container tạm; đáp án chỉ dùng để so sánh với kết quả truy vấn. Chỉ số kho khớp, container tạm được xóa và trạng thái kho đang dùng không đổi. Lượt này dùng lại môi trường Python hiện có, không phải kiểm chứng của người khác. Xem [script](../../scripts/week2_clean_reproduction.py) và [log dựng kho mới](../../artifacts/week-02/clean_reproduction.json).

Các chỉ số tham chiếu gồm 15.000 finding, 8.324 CVE khác nhau trong finding, 6.524 finding quá hạn, 1.512 finding KEV quá hạn và 525 finding chưa xác định quá hạn. Bộ dữ liệu dùng quy tắc CVSS Primary-first đã sửa và được sinh lại. Kết quả 682 test của PR tuần 1 là bằng chứng kỹ thuật riêng, không phải số câu đánh giá của tuần 2.

Thử nghiệm BM25 uniform trên 16 ý Dev có đích, mỗi ý hai cách hỏi, ghi nhận:

| Quy mô | Hit@5 nguồn chính | Đủ tập nguồn được chấp nhận |
|---|---:|---:|
| 200 fact | 31/32 | 28/32 |
| 1.000 fact | 31/32 | 27/32 |

Tám ý hành vi không thuộc mẫu số Hit@5. Đây là kết quả truy hồi Dev, chưa phải độ chính xác trả lời của agent. [Bản trích số liệu](../../artifacts/week-02/retrieval_summary.json) ghi nguồn workbook 3.4D; lượt dựng kho mới không chạy lại thí nghiệm truy hồi.

## 4. Nhận xét và giới hạn

- **Đúng kết quả chưa đủ chứng minh đúng nghĩa.** D05 có thể cùng ra 0 khi điều kiện đếm sai. Cần kiểm đúng yêu cầu ít nhất hai CVE CRITICAL khác nhau trên cùng máy. Hai lượt SQL chưa chạy riêng năm SQL đối chứng và chưa chấm phản hồi của 12 ca hành vi.
- **Dữ liệu và metadata có giới hạn.** 55 fact tham khảo chưa có dữ liệu, 935 đề xuất chưa được xác nhận độc lập về nghiệp vụ. Catalog được bàn giao dưới dạng snapshot có checksum; chuỗi tạo lại toàn bộ bản 2.2G từ bundle chưa được xác nhận đầy đủ trong bộ nộp.
- **Thiên lệch đánh giá.** Dev từng được chỉnh sau quan sát BM25; tập nghiệm thu đã được xem khi rà chất lượng. Không dùng tập nghiệm thu để điều chỉnh prompt, sinh Doc2Query hoặc chọn cấu hình. Các nguồn local có metadata dài và chi tiết hơn, nên chưa thể quy toàn bộ khác biệt cho phương pháp truy hồi.
- **Phân biệt kết quả lịch sử và mục tiêu tiếp theo.** Audit 3.4B áp dụng cho ground truth và prompt key trước bản hiện hành. Tám công tắc lỗi SQLite và ba biến thể metadata chưa bao phủ toàn bộ 22 lỗi trong bundle, cũng chưa chứng minh Copilot tự xử lý được dữ liệu hoặc định nghĩa thiếu.

## 5. Bàn giao và bước tiếp theo

Bộ nộp gồm báo cáo, [Excel 40 câu và phiếu nhận xét](SOC_Week2_Benchmark_v1_1_Review.xlsx), [câu hỏi và đáp án](../../evaluation/benchmark_v1_1/reference/README.md), [quy tắc chấm](../../evaluation/benchmark_v1_1/scoring.md), công cụ cùng [hướng dẫn chạy lại](../../docs/week2_benchmark_verification.md). Tài liệu đáp án được cung cấp cho người đánh giá và phải nằm ngoài chỉ mục truy hồi, ngữ cảnh agent và đầu vào phát triển.

Sau bàn giao, nhờ người kiểm chứng chạy lại truy vấn chuẩn và lưu log; nhờ mentor kiểm ít nhất 10 ý khác nhau tại sheet 07 của Excel. Tiếp nhận góp ý, điều chỉnh và cập nhật phiên bản nếu nội dung thay đổi. Tuần 3 bắt đầu agent nhỏ và baseline trên tập cải tiến theo [kế hoạch chính](../../docs/evaluation.md).

**Trạng thái: đã chuẩn bị bộ câu hỏi và tự kiểm SQL trên kho dựng mới; chờ kiểm chứng độc lập và review để chốt nghiệm thu.**

## 6. Sơ đồ bộ câu hỏi và kiểm chứng

```mermaid
flowchart TD
    A["40 ý · 80 cách hỏi · chia 24/16"] --> B["28 câu có SQL chuẩn và kết quả"]
    A --> C["12 câu thiếu dữ liệu hoặc mơ hồ"]
    B --> D["Kho đang có · 56/56 khớp"]
    B --> E["Kho dựng mới · 56/56 khớp"]
    C --> F["Excel và quy tắc chấm để review"]
    D --> F
    E --> F
    F --> G["Kiểm chứng độc lập và mentor xem ≥10 ý"]
    G --> H["Điều chỉnh và chốt phiên bản"]
```
