# Kế hoạch đánh giá hiện hành

## Phạm vi và phiên bản

Tuần 2 chuẩn bị bộ 40 câu có đáp án và dữ liệu cho hướng nghiên cứu 2,
chọn đúng fact khi danh mục lớn dần. Nguồn hiện hành là bộ câu hỏi v1.1
và catalog 2.2G. Các kết quả lịch sử phải ghi đúng phiên bản và mẫu số.

Bộ câu hỏi gồm 24 ý cải tiến và 16 ý nghiệm thu, mỗi ý có hai cách hỏi.
Hai cách hỏi của cùng một ý luôn nằm trong cùng tập. Xem
[bộ câu hỏi và đáp án](../evaluation/benchmark_v1_1/reference/README.md)
và [quy tắc chấm](../evaluation/benchmark_v1_1/scoring.md).

## Chuẩn bị danh mục

Dùng bundle giả làm nguồn tham khảo và mở rộng lên 200 và 1.000 fact.
Bộ 200 nằm trong bộ 1.000. Dimension và relationship được tính riêng.
Catalog hiện có 10 nguồn local thực thi được, 55 fact tham khảo chỉ có
spec và 935 đề xuất chưa xác nhận tính độc lập nghiệp vụ.

Các nhóm dễ nhầm gồm trạng thái hiện tại với lịch sử, ticket với sự kiện
cập nhật, chi tiết với tổng hợp và đối tượng gốc với phần tử trong mảng.
Dùng các cặp trong bundle làm điểm xuất phát. Xem
[catalog 2.2G](../experiments/phase22g/README.md).

Mỗi câu trả lời bằng dữ liệu có nguồn chính và tập nguồn được chấp nhận.
Nguồn thay thế chỉ được chấp nhận khi đúng hạt, bộ lọc, thời gian, cách tính
và độ phủ. Có spec không đồng nghĩa có dữ liệu thực thi. Khi thiếu dữ liệu,
cần nêu phần thiếu hoặc dùng nguồn tương đương đã có căn cứ.
Câu mơ hồ cần hỏi lại. Không suy ra số 0 từ thiếu dữ liệu.

<a id="fact-selection-experiment"></a>

## Trình tự thí nghiệm chọn fact

1. Đo truy hồi trên tập cải tiến trước, chưa cần LLM trả lời.
   Thử BM25 và các ứng viên phù hợp như embedding hoặc Doc2Query kết hợp
   embedding và reranking theo nguồn lực và giả thuyết đã ghi trước.
   Không mặc định chạy toàn bộ tổ hợp phương pháp.
2. Dùng rank_uniform làm đầu vào chính. Giữ cùng trường mô tả giữa các
   phương pháp trong từng phép so sánh. rank_label và rank_aliases là
   đối chứng hoặc phép đo phụ, không gộp điểm.
3. Chọn cấu hình lọc trên tập cải tiến theo chất lượng và chi phí.
   Sau đó mới so sánh đầy đủ hai phương án, toàn danh mục và cách lọc
   tốt nhất, ở cả hai quy mô.
4. Giữ cố định phiên bản dữ liệu, mô tả, model và quy tắc chấm trong
   từng phép so sánh. Ghi số token và giới hạn ngữ cảnh, không âm thầm
   cắt danh mục. Các lượt agent lặp lại thực hiện theo kế hoạch tuần sau.

## Chỉ số và cách chấm

- Hit@5 đo có nguồn được chấp nhận trong năm ứng viên.
- Độ đủ nguồn đo khả năng tìm đủ một tập nguồn được chấp nhận, đặc biệt
  với câu nối bảng. Không thay thế chỉ số này bằng Hit@5 nguồn chính.
- Loại câu hành vi không có đích truy hồi khỏi mẫu số Hit@5 và báo riêng.
- Khi chạy agent, đo chọn nguồn, trả lời đúng, từ chối đúng, hỏi lại đúng,
  lỗi thực thi, trả sai không cảnh báo, độ trễ và token.
- Luôn báo tử số, mẫu số và cách gộp theo ý hoặc theo cách hỏi.
- Đáp án đúng số nhưng sai phạm vi, hạt, bộ lọc hoặc thời gian không
  được tính đúng hoàn toàn. Quy tắc chi tiết nằm trong scoring.md.

## Giới hạn và phòng ngừa thiên lệch

Không đưa câu hỏi mẫu trong semantic layer, SQL, đáp án, nhãn, workbook,
kết quả chạy hoặc tài liệu nhận xét vào chỉ mục truy hồi hay ngữ cảnh agent.
Rà sự giống nhau về nghĩa giữa câu mẫu và câu đánh giá, không chỉ so chuỗi.

Dev đã được chỉnh sau quan sát BM25 và tập nghiệm thu đã được xem khi rà
chất lượng. Công bố giới hạn này. Không dùng tập nghiệm thu để điều chỉnh
prompt, tạo Doc2Query hoặc chọn cấu hình. Tách phiên chạy đánh giá khỏi
ngữ cảnh đã đọc đáp án.

Các mô phỏng dữ liệu lỗi và metadata thiếu định nghĩa được ghi đúng phạm vi
đã thực hiện. Không tuyên bố đã hoàn thành toàn bộ 22 lỗi trong bundle hoặc
Copilot tự sửa được khi chưa có bằng chứng.

## Bàn giao và kiểm chứng

Xem [hướng dẫn kiểm chứng tuần 2](week2_benchmark_verification.md)
và [báo cáo tuần 2](../reports/week-02/report_week_2.md).

Tách kiểm tra SQL chuẩn khỏi đánh giá chất lượng agent. Tự kiểm trên kho mới
không thay thế kết quả của người kiểm chứng độc lập. Việc nộp bộ tài liệu
để nhận xét được thực hiện trước khi chốt nghiệm thu.

Kế hoạch hiện hành được quản lý tại tài liệu này. Kế hoạch tuần 1 được giữ
trong lịch sử Git, các tài liệu khác dẫn liên kết về đây.
