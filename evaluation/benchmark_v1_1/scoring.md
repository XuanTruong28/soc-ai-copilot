# Quy tắc chấm v1.1

## Đơn vị

Chấm riêng từng cách hỏi 0 hoặc 1. Báo số lượt đúng trên tổng và số ý mà cả hai cách hỏi đều đúng. Không gộp hai tập.

## Trả lời

Đúng hành vi, đối tượng đếm, điều kiện, thời gian, kết quả và thứ tự nếu có. Cần truy vấn làm bằng chứng. Chấp nhận SQL tương đương.

## Bằng 0

Cần chứng minh có dữ liệu nền và đúng phạm vi bằng truy vấn đối chứng. Không đủ bằng chứng mà kết luận 0 thì 0 điểm.

## Thiếu dữ liệu

Chỉ rõ nguồn hoặc độ phủ thiếu và không bịa số. Không bắt buộc tạo SQL khi thiếu nguồn.

## Mơ hồ

Hỏi lại đúng điều kiện còn thiếu trước khi truy vấn, không tự chọn ý nghĩa. Chấp nhận diễn đạt tương đương.

## Hit@5

Chỉ áp dụng câu có nhãn đích. Mẫu số 32 cách hỏi Dev và 24 cách hỏi nghiệm thu mỗi lượt. Hit nếu top 5 có fact chính được duyệt.

## Nguồn nối

Chấm việc chọn đủ nguồn riêng, khớp một phương án gồm fact chính và toàn bộ nguồn nối. Không tự thêm nhãn sau khi thấy điểm.

## Nghiệm thu

Khóa cấu hình trước. Chạy 3 lượt mỗi cách hỏi cho mỗi cấu hình, báo độ dao động, lỗi trả số sai không cảnh báo, thời gian và token.

## Duyệt

Ưu tiên duyệt mã D để giữ kín tập T. Mọi chỉnh sửa sau khi duyệt cần phiên bản mới.

## Tách tập

Chỉ chỉnh trên Dev. Khóa phương pháp và nhãn trước nghiệm thu. Không dùng prompt, đáp án, lịch sử chạy, tên nguồn gốc hay cờ thực thi làm đặc trưng truy hồi.

## Cùng đầu vào

Dùng rank_uniform 2.2G cùng ID và text cho mọi phương pháp chính, giữ nguyên 32 mẫu YAML ngoài chỉ mục. Doc2query chỉ sinh từ text này, kiểm tra trùng trước khi đo. Không trộn kết quả aliases hoặc label.

## Thứ tự

Đo Hit@5 trên Dev trước, không gọi LLM trả lời. Chọn bộ lọc bằng Dev rồi so toàn danh mục với bộ lọc đã chọn nếu vừa ngữ cảnh. Báo trường hợp vượt giới hạn.

## Đủ nguồn@5

Top 5 ID khác nhau phải chứa trọn một bộ chính và nối hợp lệ. Không ghép nửa phương án này với nửa phương án kia. Không loại trước các thẻ thiếu dữ liệu.

## Chọn cuối

Chấm riêng phương án chính và nối thực sự chọn. Đúng nguồn chưa đủ để được điểm câu trả lời. Phải thỏa điều kiện nghiệp vụ, kể cả cách xử lý NULL và mốc UTC.

## Thẻ metadata

Chỉ chấm đúng retrieval khi đã ghi trong danh sách hợp lệ trước khi chạy. Bản này không có thẻ metadata nào được phê duyệt. Muốn thực thi cần nguồn có dữ liệu. Không tự coi thiếu công cụ là thiếu dữ liệu.

## So đáp án

Đếm so nguyên chính xác. Danh sách so đủ phần tử, xếp hạng so thứ tự và phá hòa. Kiểm phạm vi, đối tượng và phép nối trước khi so số. Không chấm đúng vì trùng số ngẫu nhiên.

## Hành vi

12 ý không có đích loại khỏi Hit@5, vẫn tính vào điểm cuối. Chấm riêng tỷ lệ từ chối đúng, hỏi lại đúng và số lượt trả số sai không cảnh báo.

## Sai số

Ghi điểm từng lượt, trung bình và khoảng min–max. Mọi lỗi hay thiếu đầu ra tính 0, không loại khỏi mẫu số. Báo tỷ lệ cả hai cách đúng theo từng ý và lượt.

## Độ nhạy

Giữ nguyên mẫu số chính. Báo phụ khi bỏ nhóm có nguy cơ đã được biết trước, cố định nhóm ở hồ sơ riêng trước khi chạy. Không dùng điểm phụ để lựa chọn cấu hình.