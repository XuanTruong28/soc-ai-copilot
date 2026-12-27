# SOC AI Copilot

SOC AI Copilot là dự án xây dựng trợ lý phân tích dữ liệu cho đội vận hành an toàn thông tin (SOC). Mục tiêu là giúp người dùng đặt câu hỏi bằng ngôn ngữ tự nhiên về lỗ hổng, tài sản và ticket, đồng thời có thể kiểm tra lại cách tính từng kết quả.

## Phạm vi hiện tại

Hệ thống đã thực thi được truy vấn có cấu trúc trên ClickHouse. Người dùng chọn đối tượng cần phân tích, phép tính, bộ lọc và thời điểm quan sát. Phần tự chuyển câu hỏi tự nhiên thành truy vấn vẫn đang trong kế hoạch phát triển.

Ví dụ, khi hỏi có bao nhiêu lỗ hổng quá hạn trên các máy chủ, người dùng có thể cần đếm số mã CVE khác nhau hoặc số cặp máy chủ và CVE cần xử lý. Một CVE xuất hiện trên ba máy được tính một lần theo cách thứ nhất và ba lần theo cách thứ hai.

## Luồng xử lý

1. **Chuẩn bị dữ liệu.** Các script kiểm tra tệp nguồn theo manifest, chuẩn hóa dữ liệu, sinh tài sản giả lập và nạp các bảng vào ClickHouse.
2. **Xác định cách tính.** Semantic layer dùng danh mục YAML để định nghĩa từng dòng dữ liệu biểu diễn điều gì, các phép tính hợp lệ và quan hệ giữa các bảng.
3. **Thực thi truy vấn.** Hệ thống kiểm tra yêu cầu, sinh SQL có tham số rồi truy vấn ClickHouse bằng tài khoản chỉ đọc. Kết quả gồm trạng thái thực thi và các dòng dữ liệu trả về.

## Dữ liệu và môi trường

Dự án sử dụng dữ liệu lỗ hổng từ NVD, CISA KEV và FIRST EPSS, cùng nhật ký xử lý ticket từ UCI. Tài sản, đơn vị sở hữu và các cặp tài sản–CVE được tạo bằng bộ sinh Synthetic V2. Các kết quả trên bộ dữ liệu này chỉ phản ánh môi trường giả lập.

Để dựng lại kho, cần Python 3.12, Docker, image ClickHouse và sáu tệp nguồn khớp với `data/manifest.json`. Repo có sẵn CISA KEV, ba tệp NVD và UCI. Xem [hướng dẫn dữ liệu](data/README.md) để lấy và xác minh EPSS trước khi dựng kho. Các bước chuẩn bị, dựng kho và chạy kiểm thử có trong [hướng dẫn vận hành](docs/RUNBOOK.md).

## Cấu trúc dự án

| Thư mục | Nội dung |
|---|---|
| `scripts/` | Kiểm tra, chuyển đổi, sinh dữ liệu và dựng lại kho |
| `warehouse/` | Định nghĩa bảng và view trong ClickHouse |
| `semantic_layer/` | Danh mục YAML, kiểm tra yêu cầu, sinh và thực thi SQL |
| `tests/` | Kiểm thử đơn vị và kiểm thử tích hợp với ClickHouse |
| `docs/` | Kiến trúc, từ điển dữ liệu và quy trình vận hành |
| [`reports/`](reports/) | Báo cáo tiến độ và kết quả nghiên cứu theo tuần |
