# 2.2G · Chọn nguồn cho câu nghiên cứu 2

Danh mục 200 nằm trong 1.000. Chỉ 10 nguồn local có thể thực thi. 55 fact mentor có spec, chưa có dữ liệu. 935 đề xuất mô tả nghiệp vụ, chưa xác nhận tính độc lập. 19 dimension và 91 quan hệ được giữ riêng.

## Đầu vào

- rank_uniform là chế độ chính. Dùng cùng text cho BM25, embedding và xếp hạng lại trong từng phép so sánh. ID chỉ dùng để tra cứu.
- rank_label giữ nhãn 2.2F làm đối chứng. rank_aliases là thử nghiệm phụ vì độ phủ bí danh lệch giữa nguồn. Không cộng điểm giữa các chế độ.
- Không đưa metadata, review, SQL, đáp án, ví dụ hoặc câu nghiệm thu vào chỉ mục. Hãy kiểm tra độ dài ngữ cảnh trước khi dùng toàn danh mục. Không âm thầm cắt bớt.
- Đo Hit@5 trên tập cải tiến trước. Sau đó mới chạy toàn danh mục và cách lọc thắng. Kế hoạch chính ở ../../docs/evaluation.md. Chưa thay đổi runner V3.

## Khi chọn xong

Tra metadata/by_id.json theo ID. Với nguồn mentor, đọc metadata/mentor.json theo khóa fact, tra riêng dimensions và relationships. Khi đổi từ ID cũ phải giữ filter ở metadata/mapping.json. Với nguồn local đọc YAML của dự án. Không thực thi công thức đề xuất.

Phân biệt đang mở với Open, ticket gốc với Task, tồn cuối ngày với phát sinh, số máy với số phần tử. Áp dụng snapshot, mandatory_filters và đúng ngoại lệ override. Tôn trọng hướng nối, chuẩn hóa, điều kiện, giới hạn thời gian và cảnh báo upper_bound. Không suy ra trường thiếu. Không suy ra số 0 từ thiếu dữ liệu.

Chốt trước tập nguồn được duyệt cho mỗi ý. Chỉ tính đúng truy hồi nếu nguồn nằm trong nhãn được chấp nhận. Kiểm tra đủ nguồn nối, hạt, phép tính, thời điểm và độ phủ riêng. Nếu nguồn thiếu dữ liệu, tìm nguồn tương đương đã duyệt hoặc nêu dữ liệu thiếu. Hỏi lại khi mơ hồ. Chấm các hành vi này riêng. Giữ tập nghiệm thu tách biệt.

Các bảng review ghi đề xuất, chưa có xác nhận mentor. Kiểm tra chuỗi không chứng minh hết trùng nghĩa. Mục 4.5 cần test hành vi riêng. Mục 5 và 6 cần thí nghiệm dữ liệu riêng. Không có phép đo Hit@5 hoặc kết quả SQL trong bản này.
