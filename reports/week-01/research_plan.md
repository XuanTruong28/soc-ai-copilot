# Kế hoạch nghiên cứu AI Copilot cho SOC

## Câu 1. Khi truy vấn trả về rỗng, bằng 0 hoặc khác mong đợi, làm sao để Copilot giải thích đúng kết quả?

Cùng một kết quả “0 finding Critical” có thể xuất hiện ở một đơn vị đã quét đủ tài sản và một đơn vị chưa quét máy nào. Em muốn kiểm tra liệu Copilot có phân biệt được hai trường hợp này trước khi trả lời hay không.

Em sẽ so sánh cùng một agent trước và sau khi bổ sung bước kiểm tra phạm vi và truy vấn đối chứng. Em phân loại sáu trường hợp gồm sai fact, sai cách đếm, sai giá trị lọc, sai khung thời gian, kho thiếu dữ liệu và kết quả thực sự bằng 0. Em sẽ ghi số câu trả lời đúng, số lần kết luận sai mà không cảnh báo và số lần hỏi lại hoặc từ chối phù hợp.

## Câu 2. Khi danh mục dữ liệu lớn dần, làm sao để Copilot chọn đúng fact thường xuyên hơn mà vẫn trả lời nhanh?

**Em chọn câu 2 làm hướng cải tiến chính.** Trong dữ liệu UCI, 24.918 ticket tạo ra 141.712 lần cập nhật. Nếu người dùng hỏi số ticket mà Copilot đếm dòng trên bảng nhật ký, SQL vẫn chạy nhưng kết quả sai. Em có thể xác định trước bảng nào phù hợp với từng câu và đo lỗi ngay ở bước chọn bảng. So với câu 3 về trí nhớ dài hạn, hướng này tận dụng được dữ liệu hiện có và ít phụ thuộc hơn vào việc xây dựng lịch sử hội thoại cho nhiều người dùng.

Em sẽ thử trên hai danh mục có khoảng 200 và 1.000 định nghĩa fact và dimension. Ở mỗi mức, em so sánh hai cách cho cùng một mô hình chọn fact.

- Cách 1 đưa toàn bộ danh sách fact cho mô hình.
- Cách 2 dùng BM25 lọc năm fact gần câu hỏi nhất rồi cho mô hình chọn.

Em sẽ đo số câu có ít nhất một fact đúng trong năm ứng viên, số câu chọn đúng fact, số câu trả lời đúng, thời gian và số token mỗi câu.

## Cách tổ chức phép đo

Em dùng chung bộ dữ liệu giả lập V2 và 40 câu hỏi, chia 24 câu để cải tiến và 16 câu để nghiệm thu. Mỗi câu có hai cách diễn đạt trong cùng một tập. Em chốt trước các fact hợp lệ, phạm vi đếm và đáp án hoặc lý do cần hỏi lại. Mỗi cách hỏi được chạy ba lần cho từng cấu hình. Em giữ nguyên mô hình và cách chấm, báo cáo số đúng trên tổng số kèm tỷ lệ.
