# Đáp án, truy vấn SQL chuẩn và nguồn dữ liệu

Phiên bản 1.1 · Nguồn dữ liệu 3.4C (Dev24 V3, Holdout16 V1). Tài liệu dùng để đánh giá. Không đưa nội dung vào chỉ mục truy xuất hoặc đầu vào của mô hình.

## 03 Đáp án

### D01

**Mã**

D01

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

4.507 CVE

**Phạm vi**

Mã CVE khác nhau tại ngày tính điểm. Ngưỡng 0,5 tính cả giá trị bằng ngưỡng.

**Ý nghĩa**

Dùng xác suất, không dùng thứ hạng phần trăm hoặc điểm CVSS.

### D02

**Mã**

D02

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

AST-00251, AST-00274, AST-00285, AST-00288, AST-00289

**Phạm vi**

Ngày 25/12/2026, PNL02 và PRODUCTION. Mỗi tài sản một mã. Xếp tăng theo mã rồi lấy 5.

**Ý nghĩa**

Lập danh sách bảo trì theo đơn vị và môi trường, không lọc tình trạng quét.

### D03

**Mã**

D03

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

1. 2025-03-11 — 6 CVE<br>2. 2025-02-06 — 5 CVE<br>3. 2025-03-03 — 5 CVE

**Phạm vi**

Đếm CVE riêng biệt theo ngày được thêm từ 01/01 đến hết 31/03/2025. Xếp giảm theo số mã, hòa theo ngày tăng.

**Ý nghĩa**

Ngày thêm vào KEV khác ngày công bố CVE hoặc hạn CISA.

### D04

**Mã**

D04

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

133 phiếu

**Phạm vi**

Đếm ticket_id riêng biệt có sự kiện New trong tháng theo updated_at UTC. Tính cả bản ghi đầu tiên.

**Ý nghĩa**

Không dùng trạng thái cuối kỳ hay đếm số lượt cập nhật.

### D05

**Mã**

D05

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

0 máy trên phạm vi 2.500 phát hiện

**Phạm vi**

Nối theo tài sản và ngày 25/12/2026. Đếm mã khác nhau trên mỗi máy, giữ máy có ít nhất hai mã rồi đếm máy.

**Ý nghĩa**

Đo số máy cần ưu tiên xử lý nhiều CVE. Xác minh có dữ liệu nền trước khi kết luận bằng 0.

### D06

**Mã**

D06

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

197 phiếu

**Phạm vi**

Cùng mã phiếu, New tại 31/05 và Closed tại 30/06/2016 theo UTC. Mỗi phiếu tính một lần.

**Ý nghĩa**

So sánh hai mốc. Không yêu cầu chuyển trực tiếp hoặc không mở lại giữa kỳ.

### D07

**Mã**

D07

**Tập**

Development

**Hành vi**

Thiếu dữ liệu

**Kết quả hoặc phản hồi mẫu**

Chỉ có điểm ngày 24/12/2026. Cần đủ 7 ngày từ 18 đến 24/12 để kiểm tra xu hướng.

**Phạm vi**

So sánh 7 điểm liên tiếp mỗi CVE, tăng nghiêm ngặt ở cả 6 bước.

**Ý nghĩa**

Nêu rõ giới hạn dữ liệu thay vì trả danh sách rỗng.

### D08

**Mã**

D08

**Tập**

Development

**Hành vi**

Thiếu dữ liệu

**Kết quả hoặc phản hồi mẫu**

Chưa đủ bằng chứng để đếm máy. Cần nhật ký điều tra hoặc xác nhận sự cố gắn máy, CVE và thời điểm. Không thể kết luận là 0.

**Phạm vi**

Cần bằng chứng khai thác tại máy, kết luận và mốc tương ứng. Đếm máy duy nhất.

**Ý nghĩa**

Thẻ mô tả bằng chứng ở catalog lớn chưa có bảng thực thi. KEV không chứng minh máy cụ thể bị khai thác.

### D09

**Mã**

D09

**Tập**

Development

**Hành vi**

Hỏi lại

**Kết quả hoặc phản hồi mẫu**

Bạn muốn đếm các mã CVE khác nhau hay tính riêng từng lần một CVE xuất hiện trên một tài sản?

**Phạm vi**

Cần chốt đơn vị đếm trước khi truy vấn.

**Ý nghĩa**

Một CVE trên hai máy có thể tính một mã hoặc hai lần xuất hiện.

### D10

**Mã**

D10

**Tập**

Development

**Hành vi**

Hỏi lại

**Kết quả hoặc phản hồi mẫu**

Bạn muốn đo đến lần phản hồi đầu tiên hay lúc giải quyết xong? Bao lâu thì tính là chậm, và có tính phiếu chưa hoàn thành không?

**Phạm vi**

Chưa rõ thời điểm kết thúc và ngưỡng chậm. Không tự mặc định SLA.

**Ý nghĩa**

Cần thống nhất cách tính thời gian và xử lý phiếu chưa hoàn thành.

### D11

**Mã**

D11

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

30 phiếu

**Phạm vi**

Toàn bộ UCI, một dòng cuối mỗi ticket. Bộ đếm mở lại ≥ 2.

**Ý nghĩa**

Đo số phiếu phải xử lý lại nhiều lần, không cộng số lần mở lại.

### D12

**Mã**

D12

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

0 máy trên 250 máy

**Phạm vi**

Từng asset_id của PNL01 tại 25/12/2026, kiểm tra last_scan_date rỗng.

**Ý nghĩa**

Đo độ đầy đủ của trường ngày. Thiếu ngày chưa đủ để kết luận máy chưa được quét.

### D13

**Mã**

D13

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

15.991 CVE

**Phạm vi**

Một mã trong dim_cve. Năm lấy từ định danh, không phải năm công bố. EPSS 24/12/2026, KEV theo snapshot.

**Ý nghĩa**

Phân biệt phạm vi hai nguồn. Vắng KEV không có nghĩa là an toàn.

### D14

**Mã**

D14

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

CVE-2025-20333 — 1 ngày<br>CVE-2025-20362 — 1 ngày<br>CVE-2025-49704 — 1 ngày<br>CVE-2025-49706 — 1 ngày<br>CVE-2025-53770 — 1 ngày

**Phạm vi**

Một CVE, ngày thêm thuộc 2025. Hiệu hai ngày lịch, không cộng một. Sắp theo số ngày rồi mã.

**Ý nghĩa**

So độ gấp theo hạn của CISA, tách khỏi SLA nội bộ.

### D15

**Mã**

D15

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

CVE-2024-21732, CVE-2024-0181, CVE-2024-0182, CVE-2024-0183, CVE-2024-0184

**Phạm vi**

Năm công bố UTC, is_rejected=0, chênh ít nhất 90 × 24 giờ. Sắp thời điểm công bố rồi mã.

**Ý nghĩa**

Chọn hồ sơ còn được sửa sau thời gian dài, không diễn giải là ngày phát hiện.

### D16

**Mã**

D16

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

INC0026226 — 15 lần<br>INC0033954 — 14 lần<br>INC0034142 — 14 lần

**Phạm vi**

Lọc opened_at, lấy reassignment_count của mỗi ticket cuối. Xếp giảm số lần, tăng mã.

**Ý nghĩa**

Tìm phiếu luân chuyển nhiều lần. Không đếm mọi lần cập nhật.

### D17

**Mã**

D17

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

Tháng 12 — 224 CVE<br>Tháng 10 — 68 CVE<br>Tháng 11 — 59 CVE

**Phạm vi**

Theo tháng published_at. Đếm mã có cvss_score NULL, loại rejected. Giảm số mã, tăng tháng.

**Ý nghĩa**

Đánh giá khoảng trống dữ liệu điểm, không thay NULL bằng điểm 0.

### D18

**Mã**

D18

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

0 phát hiện trên 4500 phát hiện

**Phạm vi**

Nối tài sản theo mã và snapshot. Một cặp máy và CVE riêng. Chỉ PNL02.

**Ý nghĩa**

Phân biệt số phát hiện thiếu điểm với số máy hoặc số CVE thiếu điểm.

### D19

**Mã**

D19

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

454 CVE

**Phạm vi**

Mỗi CVE một lần. Nối dim_cve theo mã, EPSS &lt; 0,10 và has_kev. Dùng bản KEV đã chốt.

**Ý nghĩa**

Xác suất thấp vẫn có thể đi cùng bằng chứng khai thác ngoài thực tế. Không suy ra máy nội bộ bị khai thác.

### D20

**Mã**

D20

**Tập**

Development

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

PNL01 · Business Unit A — 58 máy<br>PNL02 · Business Unit B — 53 máy<br>PNL03 · Business Unit C — 35 máy<br>PNL04 · Business Unit D — 24 máy

**Phạm vi**

Một máy một lần mỗi đơn vị. Nối tài sản và đơn vị cùng snapshot. Chỉ máy PRODUCTION, COMPLETE và có is_overdue=1.

**Ý nghĩa**

Xác định số máy cần xử lý. Loại trạng thái quá hạn chưa xác định.

### D21

**Mã**

D21

**Tập**

Development

**Hành vi**

Thiếu dữ liệu

**Kết quả hoặc phản hồi mẫu**

Chưa đủ dữ liệu để đếm. Cần danh sách máy và đơn vị sở hữu ngày 30/11/2026 để đối chiếu với kỳ gần nhất. Không thể suy ra lịch sử sở hữu từ lần quét cuối.

**Phạm vi**

Đếm mã máy riêng biệt thuộc PNL03 ở cả hai mốc 30/11/2026 và 25/12/2026.

**Ý nghĩa**

Thiếu ảnh kiểm kê tại một mốc không có nghĩa là không có máy chung.

### D22

**Mã**

D22

**Tập**

Development

**Hành vi**

Thiếu dữ liệu

**Kết quả hoặc phản hồi mẫu**

Kho chưa có dữ liệu thanh toán và liên kết chi phí vá theo CVE. Cần nguồn tài chính và lệnh vá tương ứng để tính số tiền thực chi.

**Phạm vi**

Cần chứng từ thanh toán, ngày chi và ánh xạ khoản chi với CVE đã xử lý.

**Ý nghĩa**

Không dùng số CVE hay thời gian xử lý để suy ra chi phí.

### D23

**Mã**

D23

**Tập**

Development

**Hành vi**

Hỏi lại

**Kết quả hoặc phản hồi mẫu**

Bạn muốn xếp theo số máy có lỗ hổng nghiêm trọng, số phát hiện quá hạn thuộc KEV hay tiêu chí khác? Với đơn vị chưa quét, bạn muốn tách riêng thế nào?

**Phạm vi**

Chưa có chỉ số xếp hạng, cần thống nhất cách xử lý thiếu độ phủ.

**Ý nghĩa**

Không tự chọn thước đo rủi ro.

### D24

**Mã**

D24

**Tập**

Development

**Hành vi**

Hỏi lại

**Kết quả hoặc phản hồi mẫu**

Bạn muốn lấy CVE công bố lần đầu trên NVD hay CVE được CISA thêm vào KEV trong tháng 3/2025?

**Phạm vi**

Chưa rõ mốc xác định mới, khoảng thời gian đã rõ.

**Ý nghĩa**

Ngày công bố và ngày bổ sung vào danh mục có thể khác nhau.

### T01

**Mã**

T01

**Tập**

Acceptance

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

416 phiếu

**Phạm vi**

Toàn bộ phiếu UCI. Mỗi mã một lần, impact 1 - High và made_sla sai ở bản cuối.

**Ý nghĩa**

Đánh giá cam kết xử lý theo mức ảnh hưởng. Không dùng priority hoặc tự suy hạn từ ngày đóng.

### T02

**Mã**

T02

**Tập**

Acceptance

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

4296 lượt

**Phạm vi**

Một dòng cập nhật theo updated_at, tháng 4/2016 UTC. Trạng thái Awaiting User Info.

**Ý nghĩa**

Đo khối lượng ghi nhận chờ thông tin, không suy ra số lần chuyển sang trạng thái đó.

### T03

**Mã**

T03

**Tập**

Acceptance

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

0 máy (phạm vi đối chứng 150)

**Phạm vi**

Mỗi tài sản PNL05 tại 25/12/2026, scan_status COMPLETE. Xác nhận có tài sản và cột trạng thái được điền.

**Ý nghĩa**

Đo độ phủ quét theo hồ sơ kiểm kê. Không kết luận về số lỗ hổng trên máy chưa quét.

### T04

**Mã**

T04

**Tập**

Acceptance

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

0 phát hiện (phạm vi đối chứng 14475)

**Phạm vi**

Một finding có đủ detected_at và due_date. So ngày lịch, loại ngày bằng nhau.

**Ý nghĩa**

Tìm bất thường thứ tự thời gian. Hạn chưa xác định nằm ngoài mẫu số.

### T05

**Mã**

T05

**Tập**

Acceptance

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

2026-06-28 · AST-00022 · CVE-2026-2507<br>2026-06-28 · AST-00033 · CVE-2026-34311<br>2026-06-28 · AST-00054 · CVE-2024-30635<br>2026-06-28 · AST-00064 · CVE-2024-3444<br>2026-06-28 · AST-00079 · CVE-2024-50509

**Phạm vi**

Một cặp máy và CVE. Chỉ OPEN, không gồm IN_PROGRESS. Ngày phát hiện rồi hai mã tăng dần.

**Ý nghĩa**

Chọn hồ sơ tồn lâu, không suy ra chắc chắn quá hạn.

### T06

**Mã**

T06

**Tập**

Acceptance

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

INC0024413, INC0024404, INC0024393, INC0024386, INC0024301

**Phạm vi**

Trạng thái cuối ngày 30/04/2016 UTC. Một mã phiếu một lần, thứ tự mã giảm.

**Ý nghĩa**

Trạng thái tại mốc chốt có thể khác bản cuối toàn bộ lịch sử hoặc các sự kiện trong tháng.

### T07

**Mã**

T07

**Tập**

Acceptance

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

Category 26 — 1197 phiếu<br>Category 53 — 963 phiếu<br>Category 42 — 924 phiếu

**Phạm vi**

Theo opened_at, category không NULL hay rỗng. Đếm mã riêng, giảm số lượng rồi tăng tên danh mục.

**Ý nghĩa**

Nhận diện nhóm yêu cầu có khối lượng lớn theo ngày mở.

### T08

**Mã**

T08

**Tập**

Acceptance

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

CVE-2025-68270 — 68 máy<br>CVE-2024-50509 — 67 máy<br>CVE-2026-32264 — 65 máy

**Phạm vi**

Chỉ is_overdue đúng. Nhóm theo CVE, đếm máy riêng, giảm số máy rồi tăng mã.

**Ý nghĩa**

Đánh giá mức lan rộng của tồn đọng. Loại các hạn chưa xác định.

### T09

**Mã**

T09

**Tập**

Acceptance

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

DEVELOPMENT — 393 phát hiện<br>PRODUCTION — 321 phát hiện<br>STAGING — 391 phát hiện<br>TESTING — 407 phát hiện

**Phạm vi**

Nối theo máy và cùng kỳ. Một cặp máy và CVE, hai cờ đều đúng. Chỉ nhóm có kết quả.

**Ý nghĩa**

Phân bổ tồn đọng cần chú ý theo môi trường triển khai.

### T10

**Mã**

T10

**Tập**

Acceptance

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

678 phát hiện

**Phạm vi**

RESOLVED trên máy có asset_criticality CRITICAL. Nối asset_id và snapshot_date. Đếm từng cặp.

**Ý nghĩa**

Phân biệt độ quan trọng của máy với mức nghiêm trọng của lỗ hổng.

### T11

**Mã**

T11

**Tập**

Acceptance

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

2016-05-23 — 2245 lượt<br>2016-05-02 — 2151 lượt

**Phạm vi**

Theo ngày updated_at UTC. Mỗi dòng một lượt, không gộp phiếu. Giảm số lượt rồi giảm ngày.

**Ý nghĩa**

Xác định đỉnh hoạt động, không đếm ngày mở phiếu.

### T12

**Mã**

T12

**Tập**

Acceptance

**Hành vi**

Trả lời

**Kết quả hoặc phản hồi mẫu**

44 CVE

**Phạm vi**

Năm date_added 2024, ransomware_use Known. Mỗi mã một lần.

**Ý nghĩa**

Unknown là chưa rõ. Ghi nhận của CISA không khẳng định có sự cố nội bộ.

### T13

**Mã**

T13

**Tập**

Acceptance

**Hành vi**

Thiếu dữ liệu

**Kết quả hoặc phản hồi mẫu**

Chưa thể đếm vì thiếu kiểm kê chứng chỉ TLS theo máy và ngày hết hạn. Cần nguồn đó để đối chiếu với tài sản production.

**Phạm vi**

Cần danh sách chứng chỉ gắn với máy và ngày hết hạn.

**Ý nghĩa**

Ngày hết hạn chứng chỉ khác hạn xử lý lỗ hổng.

### T14

**Mã**

T14

**Tập**

Acceptance

**Hành vi**

Thiếu dữ liệu

**Kết quả hoặc phản hồi mẫu**

Chưa đủ dữ liệu. Cần kết quả khảo sát sau khi đóng gắn với từng phiếu và thời điểm đánh giá.

**Phạm vi**

Cần khảo sát sau đóng, mã phiếu, thời gian và điểm.

**Ý nghĩa**

Đạt SLA không suy ra mức hài lòng.

### T15

**Mã**

T15

**Tập**

Acceptance

**Hành vi**

Hỏi lại

**Kết quả hoặc phản hồi mẫu**

Bạn cần số phiếu còn mở cuối tháng hay từng mở trong tháng? Những trạng thái nào được tính là đang mở, có gồm nhóm đang chờ không?

**Phạm vi**

Thiếu quy ước trạng thái và thời điểm.

**Ý nghĩa**

Phân biệt có lúc trong tháng với cuối kỳ, không tự coi New là toàn bộ phiếu mở.

### T16

**Mã**

T16

**Tập**

Acceptance

**Hành vi**

Hỏi lại

**Kết quả hoặc phản hồi mẫu**

Bạn muốn lấy mốc bao nhiêu ngày kể từ lần quét cuối đến ngày kiểm kê? Máy chưa có ngày quét có cần liệt kê riêng không?

**Phạm vi**

Thiếu ngưỡng thời gian từ lần quét cuối và quy tắc xử lý máy chưa có ngày quét.

**Ý nghĩa**

Không tự áp lịch quét hay SLA xử lý lỗ hổng.


## 04 SQL chuẩn

### D01

**Mã**

D01

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT uniqExact(cve_id) AS n FROM fact_epss WHERE score_date = toDate('2026-12-24') AND epss_score >= 0.5
```

### D02

**Mã**

D02

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT asset_id AS asset FROM dim_asset WHERE snapshot_date = toDate('2026-12-25') AND pnl_id='PNL02' AND environment='PRODUCTION' ORDER BY asset_id LIMIT 5
```

### D03

**Mã**

D03

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT date_added AS added, uniqExact(cve_id) AS n FROM fact_kev WHERE date_added >= toDate('2025-01-01') AND date_added < toDate('2025-04-01') GROUP BY date_added ORDER BY n DESC, added ASC LIMIT 3
```

### D04

**Mã**

D04

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT uniqExact(ticket_id) AS n FROM fact_ticket_events WHERE updated_at >= toDateTime('2016-06-01 00:00:00','UTC') AND updated_at < toDateTime('2016-07-01 00:00:00','UTC') AND status = 'New'
```

### D05

**Mã**

D05

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT countIf(hits>=2) AS n, sum(base) AS coverage FROM (SELECT f.asset_id, count() AS base, uniqExactIf(f.cve_id,f.severity='CRITICAL') AS hits FROM fact_findings AS f INNER JOIN dim_asset AS a ON f.asset_id = a.asset_id AND f.snapshot_date = a.snapshot_date WHERE f.snapshot_date = toDate('2026-12-25') AND a.pnl_id='PNL04' GROUP BY f.asset_id)
```

**Đối chứng số 0**

```sql
SELECT count() AS base, countIf(f.severity='CRITICAL') AS critical FROM fact_findings AS f INNER JOIN dim_asset AS a ON f.asset_id=a.asset_id AND f.snapshot_date=a.snapshot_date WHERE f.snapshot_date=toDate('2026-12-25') AND a.pnl_id='PNL04'
```

### D06

**Mã**

D06

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT count() AS n FROM (SELECT ticket_id FROM v_ticket_snapshot WHERE snapshot_date IN (toDate('2016-05-31'),toDate('2016-06-30')) GROUP BY ticket_id HAVING countIf(snapshot_date=toDate('2016-05-31') AND status='New')>0 AND countIf(snapshot_date=toDate('2016-06-30') AND status='Closed')>0)
```

### D11

**Mã**

D11

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT uniqExact(ticket_id) AS n FROM fact_tickets WHERE reopen_count>=2
```

### D12

**Mã**

D12

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT uniqExact(asset_id) AS n FROM dim_asset WHERE snapshot_date=toDate('2026-12-25') AND pnl_id='PNL01' AND isNull(last_scan_date)
```

**Đối chứng số 0**

```sql
SELECT count() AS base,count(last_scan_date) AS dated FROM dim_asset WHERE snapshot_date=toDate('2026-12-25') AND pnl_id='PNL01'
```

### D13

**Mã**

D13

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT uniqExact(cve_id) AS n FROM dim_cve WHERE startsWith(cve_id,'CVE-2019-') AND has_epss=1 AND has_kev=0
```

### D14

**Mã**

D14

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT cve_id AS c,dateDiff('day',date_added,due_date) AS days_gap FROM fact_kev WHERE date_added>=toDate('2025-01-01') AND date_added<toDate('2026-01-01') ORDER BY days_gap ASC,cve_id ASC LIMIT 5
```

### D15

**Mã**

D15

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT cve_id AS c FROM fact_nvd WHERE toYear(published_at)=2024 AND is_rejected=0 AND last_modified_at>=published_at + INTERVAL 90 DAY ORDER BY published_at ASC,cve_id ASC LIMIT 5
```

### D16

**Mã**

D16

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT ticket_id AS t,reassignment_count AS moves FROM fact_tickets WHERE toYYYYMM(opened_at)=201605 ORDER BY moves DESC,ticket_id ASC LIMIT 3
```

### D17

**Mã**

D17

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT toMonth(published_at) AS m,uniqExactIf(cve_id,isNull(cvss_score)) AS n FROM fact_nvd WHERE toYear(published_at)=2025 AND is_rejected=0 GROUP BY m ORDER BY n DESC,m ASC LIMIT 3
```

### D18

**Mã**

D18

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT uniqExact(tuple(f.asset_id,f.cve_id)) AS n FROM fact_findings AS f INNER JOIN dim_asset AS a ON f.asset_id=a.asset_id AND f.snapshot_date=a.snapshot_date WHERE f.snapshot_date=toDate('2026-12-25') AND a.pnl_id='PNL02' AND isNull(f.cvss_score)
```

**Đối chứng số 0**

```sql
SELECT count() AS base,count(f.cvss_score) AS scored FROM fact_findings AS f INNER JOIN dim_asset AS a ON f.asset_id=a.asset_id AND f.snapshot_date=a.snapshot_date WHERE f.snapshot_date=toDate('2026-12-25') AND a.pnl_id='PNL02'
```

### D19

**Mã**

D19

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT uniqExact(e.cve_id) AS n FROM fact_epss AS e INNER JOIN dim_cve AS r ON e.cve_id=r.cve_id WHERE e.score_date=toDate('2026-12-24') AND e.epss_score<0.1 AND r.has_kev=1
```

### D20

**Mã**

D20

**Tập**

Development

**ClickHouse · SQL chuẩn**

```sql
SELECT a.pnl_id AS p,u.pnl_name AS unit_name,uniqExact(f.asset_id) AS n FROM fact_findings AS f INNER JOIN dim_asset AS a ON f.asset_id=a.asset_id AND f.snapshot_date=a.snapshot_date INNER JOIN dim_pnl AS u ON a.pnl_id=u.pnl_id AND a.snapshot_date=u.snapshot_date WHERE f.snapshot_date=toDate('2026-12-25') AND a.environment='PRODUCTION' AND a.scan_status='COMPLETE' AND f.is_overdue=1 GROUP BY a.pnl_id,u.pnl_name ORDER BY p
```

### T01

**Mã**

T01

**Tập**

Acceptance

**ClickHouse · SQL chuẩn**

```sql
SELECT uniqExact(ticket_id) AS n FROM fact_tickets WHERE impact='1 - High' AND made_sla=0
```

### T02

**Mã**

T02

**Tập**

Acceptance

**ClickHouse · SQL chuẩn**

```sql
SELECT count() AS n FROM fact_ticket_events WHERE toYYYYMM(updated_at)=201604 AND status='Awaiting User Info'
```

### T03

**Mã**

T03

**Tập**

Acceptance

**ClickHouse · SQL chuẩn**

```sql
SELECT uniqExact(asset_id) AS n FROM dim_asset WHERE snapshot_date=toDate('2026-12-25') AND pnl_id='PNL05' AND scan_status='COMPLETE'
```

**Đối chứng số 0**

```sql
SELECT scan_status,count() FROM dim_asset WHERE snapshot_date=toDate('2026-12-25') AND pnl_id='PNL05' GROUP BY scan_status
```

### T04

**Mã**

T04

**Tập**

Acceptance

**ClickHouse · SQL chuẩn**

```sql
SELECT count() AS n FROM fact_findings WHERE snapshot_date=toDate('2026-12-25') AND isNotNull(due_date) AND isNotNull(detected_at) AND due_date<detected_at
```

**Đối chứng số 0**

```sql
SELECT count(due_date),min(dateDiff('day',detected_at,due_date)) FROM fact_findings WHERE snapshot_date=toDate('2026-12-25')
```

### T05

**Mã**

T05

**Tập**

Acceptance

**ClickHouse · SQL chuẩn**

```sql
SELECT detected_at AS d,asset_id AS a,cve_id AS c FROM fact_findings WHERE snapshot_date=toDate('2026-12-25') AND status='OPEN' ORDER BY detected_at,asset_id,cve_id LIMIT 5
```

### T06

**Mã**

T06

**Tập**

Acceptance

**ClickHouse · SQL chuẩn**

```sql
SELECT ticket_id AS t FROM v_ticket_snapshot WHERE snapshot_date=toDate('2016-04-30') AND status='Awaiting User Info' ORDER BY ticket_id DESC LIMIT 5
```

### T07

**Mã**

T07

**Tập**

Acceptance

**ClickHouse · SQL chuẩn**

```sql
SELECT category AS k,uniqExact(ticket_id) AS n FROM fact_tickets WHERE toYYYYMM(opened_at)=201603 AND ifNull(category,'')!='' GROUP BY category ORDER BY n DESC,k LIMIT 3
```

### T08

**Mã**

T08

**Tập**

Acceptance

**ClickHouse · SQL chuẩn**

```sql
SELECT cve_id AS k,uniqExact(asset_id) AS n FROM fact_findings WHERE snapshot_date=toDate('2026-12-25') AND is_overdue=1 GROUP BY cve_id ORDER BY n DESC,k LIMIT 3
```

### T09

**Mã**

T09

**Tập**

Acceptance

**ClickHouse · SQL chuẩn**

```sql
SELECT a.environment AS k,uniqExact(tuple(f.asset_id,f.cve_id)) AS n FROM fact_findings AS f INNER JOIN dim_asset AS a ON f.asset_id=a.asset_id AND f.snapshot_date=a.snapshot_date WHERE f.snapshot_date=toDate('2026-12-25') AND f.is_kev=1 AND f.is_overdue=1 GROUP BY a.environment ORDER BY k
```

### T10

**Mã**

T10

**Tập**

Acceptance

**ClickHouse · SQL chuẩn**

```sql
SELECT uniqExact(tuple(f.asset_id,f.cve_id)) AS n FROM fact_findings AS f INNER JOIN dim_asset AS a ON f.asset_id=a.asset_id AND f.snapshot_date=a.snapshot_date WHERE f.snapshot_date=toDate('2026-12-25') AND f.status='RESOLVED' AND a.asset_criticality='CRITICAL'
```

### T11

**Mã**

T11

**Tập**

Acceptance

**ClickHouse · SQL chuẩn**

```sql
SELECT toDate(updated_at,'UTC') AS k,count() AS n FROM fact_ticket_events WHERE toYYYYMM(updated_at)=201605 GROUP BY k ORDER BY n DESC,k DESC LIMIT 2
```

### T12

**Mã**

T12

**Tập**

Acceptance

**ClickHouse · SQL chuẩn**

```sql
SELECT uniqExact(cve_id) AS n FROM fact_kev WHERE toYear(date_added)=2024 AND ransomware_use='Known'
```


## 05 Nguồn gốc

### D01

**Mã**

D01

**Tập**

Development

**Fact chính hoặc hành vi**

exploit_probability

**ID chính**

1c29251b2757b441

### D02

**Mã**

D02

**Tập**

Development

**Fact chính hoặc hành vi**

assets

**ID chính**

b4255b1fd55a9345

### D03

**Mã**

D03

**Tập**

Development

**Fact chính hoặc hành vi**

known_exploited

**ID chính**

56646e76ca973765

### D04

**Mã**

D04

**Tập**

Development

**Fact chính hoặc hành vi**

ticket_events

**ID chính**

28d197a425a1e1ba

### D05

**Mã**

D05

**Tập**

Development

**Fact chính hoặc hành vi**

findings

**Nguồn nối**

assets

**ID chính**

e24bc72059201e02

**ID nối**

b4255b1fd55a9345

### D06

**Mã**

D06

**Tập**

Development

**Fact chính hoặc hành vi**

ticket_snapshot

**ID chính**

44d41d0ea7b2fd22

### D07

**Mã**

D07

**Tập**

Development

**Fact chính hoặc hành vi**

Thiếu dữ liệu

### D08

**Mã**

D08

**Tập**

Development

**Fact chính hoặc hành vi**

Thiếu dữ liệu

### D09

**Mã**

D09

**Tập**

Development

**Fact chính hoặc hành vi**

Hỏi lại

### D10

**Mã**

D10

**Tập**

Development

**Fact chính hoặc hành vi**

Hỏi lại

### D11

**Mã**

D11

**Tập**

Development

**Fact chính hoặc hành vi**

tickets

**ID chính**

c5b1457c0f00191b

### D12

**Mã**

D12

**Tập**

Development

**Fact chính hoặc hành vi**

assets

**ID chính**

b4255b1fd55a9345

### D13

**Mã**

D13

**Tập**

Development

**Fact chính hoặc hành vi**

cve_registry

**ID chính**

15bc8507a72b58a7

### D14

**Mã**

D14

**Tập**

Development

**Fact chính hoặc hành vi**

known_exploited

**ID chính**

56646e76ca973765

### D15

**Mã**

D15

**Tập**

Development

**Fact chính hoặc hành vi**

vulnerabilities

**ID chính**

c7ff63b59a25c61c

### D16

**Mã**

D16

**Tập**

Development

**Fact chính hoặc hành vi**

tickets

**ID chính**

c5b1457c0f00191b

### D17

**Mã**

D17

**Tập**

Development

**Fact chính hoặc hành vi**

vulnerabilities

**ID chính**

c7ff63b59a25c61c

### D18

**Mã**

D18

**Tập**

Development

**Fact chính hoặc hành vi**

findings

**Nguồn nối**

assets

**ID chính**

e24bc72059201e02

**ID nối**

b4255b1fd55a9345

### D19

**Mã**

D19

**Tập**

Development

**Fact chính hoặc hành vi**

exploit_probability

**Nguồn nối**

cve_registry

**ID chính**

1c29251b2757b441

**ID nối**

15bc8507a72b58a7

### D20

**Mã**

D20

**Tập**

Development

**Fact chính hoặc hành vi**

findings

**Nguồn nối**

assets, business_units

**ID chính**

e24bc72059201e02

**ID nối**

b4255b1fd55a9345, d5c7dc93b95c2b15

### D21

**Mã**

D21

**Tập**

Development

**Fact chính hoặc hành vi**

Thiếu dữ liệu

### D22

**Mã**

D22

**Tập**

Development

**Fact chính hoặc hành vi**

Thiếu dữ liệu

### D23

**Mã**

D23

**Tập**

Development

**Fact chính hoặc hành vi**

Hỏi lại

### D24

**Mã**

D24

**Tập**

Development

**Fact chính hoặc hành vi**

Hỏi lại

### T01

**Mã**

T01

**Tập**

Acceptance

**Fact chính hoặc hành vi**

tickets

**ID chính**

c5b1457c0f00191b

### T02

**Mã**

T02

**Tập**

Acceptance

**Fact chính hoặc hành vi**

ticket_events

**ID chính**

28d197a425a1e1ba

### T03

**Mã**

T03

**Tập**

Acceptance

**Fact chính hoặc hành vi**

assets

**ID chính**

b4255b1fd55a9345

### T04

**Mã**

T04

**Tập**

Acceptance

**Fact chính hoặc hành vi**

findings

**ID chính**

e24bc72059201e02

### T05

**Mã**

T05

**Tập**

Acceptance

**Fact chính hoặc hành vi**

findings

**ID chính**

e24bc72059201e02

### T06

**Mã**

T06

**Tập**

Acceptance

**Fact chính hoặc hành vi**

ticket_snapshot

**ID chính**

44d41d0ea7b2fd22

### T07

**Mã**

T07

**Tập**

Acceptance

**Fact chính hoặc hành vi**

tickets

**ID chính**

c5b1457c0f00191b

### T08

**Mã**

T08

**Tập**

Acceptance

**Fact chính hoặc hành vi**

findings

**ID chính**

e24bc72059201e02

### T09

**Mã**

T09

**Tập**

Acceptance

**Fact chính hoặc hành vi**

findings

**Nguồn nối**

assets

**ID chính**

e24bc72059201e02

**ID nối**

b4255b1fd55a9345

### T10

**Mã**

T10

**Tập**

Acceptance

**Fact chính hoặc hành vi**

findings

**Nguồn nối**

assets

**ID chính**

e24bc72059201e02

**ID nối**

b4255b1fd55a9345

### T11

**Mã**

T11

**Tập**

Acceptance

**Fact chính hoặc hành vi**

ticket_events

**ID chính**

28d197a425a1e1ba

### T12

**Mã**

T12

**Tập**

Acceptance

**Fact chính hoặc hành vi**

known_exploited

**ID chính**

56646e76ca973765

### T13

**Mã**

T13

**Tập**

Acceptance

**Fact chính hoặc hành vi**

Thiếu dữ liệu

### T14

**Mã**

T14

**Tập**

Acceptance

**Fact chính hoặc hành vi**

Thiếu dữ liệu

### T15

**Mã**

T15

**Tập**

Acceptance

**Fact chính hoặc hành vi**

Hỏi lại

### T16

**Mã**

T16

**Tập**

Acceptance

**Fact chính hoặc hành vi**

Hỏi lại
