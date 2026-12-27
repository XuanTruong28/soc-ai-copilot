# Kế hoạch nghiên cứu AI Copilot cho SOC

## Câu 1. Khi truy vấn trả về rỗng, bằng 0 hoặc khác mong đợi, Copilot nên giải thích thế nào?

Kết quả “0 finding Critical” có thể đến từ một đơn vị đã quét đủ tài sản hoặc một đơn vị chưa quét máy nào. Em sẽ so sánh cùng một Copilot trước và sau khi bổ sung bước kiểm tra fact, cách đếm, bộ lọc, thời gian và độ phủ dữ liệu. Em sẽ ghi số câu trả lời đúng, số lần kết luận sai mà không cảnh báo và số lần hỏi lại hoặc từ chối phù hợp.

## Câu 2. Khi danh mục lớn dần, làm sao để Copilot chọn đúng fact dù người dùng diễn đạt khác nhau?

**Em chọn câu 2 vì có thể xác định lỗi ngay ở bước chọn dữ liệu.** Trong bộ UCI, 24.918 ticket có 141.712 lượt cập nhật. Hai câu “Có bao nhiêu ticket?” và “Có bao nhiêu lượt cập nhật ticket?” dùng gần như cùng từ khóa nhưng cần đếm hai đối tượng khác nhau. Ngược lại, “Cuối tháng 5 còn bao nhiêu phiếu chưa đóng?” và “Khi tháng 5 kết thúc, còn tồn bao nhiêu ticket?” cần cùng dữ liệu lịch sử.

BM25 có thể bỏ sót fact khi cách hỏi ít trùng từ với mô tả trong danh mục. Từ góp ý của nhóm, em sẽ dùng **doc2query kết hợp embedding** làm mốc so sánh chính. Với mỗi fact, doc2query sinh các câu hỏi mẫu từ mô tả. Hệ thống dùng embedding để tìm các fact gần câu hỏi người dùng về nghĩa.

**Hướng em muốn thử là xếp hạng lại theo đối tượng cần đếm và thời điểm.** Từ 20 ứng viên do doc2query và embedding tìm được, em dùng một mô hình xếp hạng (cross-encoder) đọc từng cặp câu hỏi và mô tả fact, bao gồm ý nghĩa một dòng và phạm vi thời gian. Năm fact đứng đầu được chuyển cho Copilot chọn. Em muốn biết bước này có giúp phân biệt ticket với lượt cập nhật, trạng thái hiện tại với lịch sử hay không.

## Cách kiểm chứng

Ở mỗi quy mô khoảng 200 và 1.000 định nghĩa fact và dimension, em so sánh bốn cách chọn ứng viên cho cùng một mô hình.

1. Đưa toàn bộ danh sách fact vào ngữ cảnh nếu vừa giới hạn của mô hình.
2. Dùng BM25 lấy 5 fact.
3. Dùng doc2query và embedding lấy 5 fact.
4. Dùng cùng danh sách 20 ứng viên của cách 3, xếp hạng lại rồi lấy 5 fact.

Em dùng 40 câu hỏi trên dữ liệu UCI và Synthetic V2, chia 24 câu để phát triển và 16 câu để nghiệm thu. Mỗi câu có hai cách diễn đạt trong cùng một tập. Em chốt trước fact hợp lệ, đáp án và trường hợp cần hỏi lại. Câu hỏi nghiệm thu được giữ riêng khi sinh câu mẫu và điều chỉnh mô hình. Mỗi cách diễn đạt chạy ba lần cho từng cấu hình.

Em sẽ so sánh số câu có fact đúng trong 5 ứng viên, số câu chọn đúng fact, số câu trả lời đúng, thời gian và token mỗi yêu cầu. Em chấm riêng các câu cần hỏi lại. Khi so sánh cách 3 và 4, em sẽ kiểm tra fact đúng có nằm trong 20 ứng viên ban đầu không, bao nhiêu câu được sửa đúng hoặc bị đổi từ đúng sang sai và thời gian tăng thêm.
