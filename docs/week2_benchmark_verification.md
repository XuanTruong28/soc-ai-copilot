# Kiểm chứng bộ câu hỏi tuần 2

Nguồn hiện hành là bộ câu hỏi v1.1, Dev24 V3, Holdout16 V1, catalog 2.2G và Excel 3.4C. Từ gốc repository, dùng Bash/WSL, Python 3.12 với dependency trong requirements.txt và Docker Linux amd64. Không gửi hoặc commit mật khẩu, .env, trạng thái local hay dữ liệu ngoài phạm vi được phép.

## Dựng kho mới để kiểm SQL chuẩn

Dùng bản clone có lịch sử Git chứa commit fix tuần 1 `2862005bc9d477de6b7f3a598bda6505185550f8`. Chuẩn bị đúng sáu nguồn thô theo data/manifest.json, lấy file LFS nếu cần và làm theo [RUNBOOK](RUNBOOK.md). Công cụ không tự thay nguồn thiếu bằng ngày hoặc phiên bản khác. Nguồn đầu vào, image và dependency phải có sẵn hoặc có thể tải theo quyền sử dụng tương ứng.

Kiểm đầu vào trước:

```bash
.venv-wsl/bin/python -I -B -u scripts/week2_clean_reproduction.py --repo "$PWD" --inputs-repo "$PWD" --output-dir "$HOME/.local/share/soc-week2/verification-results"
```

Sau khi kiểm đầu vào đạt, dựng kho và chạy SQL:

```bash
.venv-wsl/bin/python -I -B -u scripts/week2_clean_reproduction.py --repo "$PWD" --inputs-repo "$PWD" --output-dir "$HOME/.local/share/soc-week2/verification-results" --run
```

Công cụ dùng mã dựng kho đã ghim và tạo thư mục/container tạm với cổng loopback ngẫu nhiên. Nó thực thi 28 SQL hai lượt bằng tài khoản chỉ đọc, kiểm chỉ số tham chiếu rồi dọn container. Không đọc hoặc thay active-week2.json và không dùng kho đang có. Nếu thiếu image đã ghim, công cụ tải image đó.

Kỳ vọng `PASS | 28/28 BOTH RUNS`, `temporary_container_removed: true` và `active_state_unchanged: true` trong JSON. [Log tự kiểm trên kho dựng mới](../artifacts/week-02/clean_reproduction.json) đã đạt các điều kiện này. Môi trường Python được dùng lại, không cài dependency mới trong lượt kiểm; không chạy lại 682 test tuần 1.

## Kiểm trên kho tuần 2 đã có

Đường này dành cho người đã có container soc-clickhouse-week2 cùng cấu hình local hợp lệ tại ~/.local/share/soc-week2/active-week2.json. Công cụ xác minh container, cổng, tài khoản soc_agent và readonly=1 trước khi chạy. Nếu chưa có môi trường này, dùng cách dựng kho mới ở trên.

```bash
.venv-wsl/bin/python -I -B -u scripts/rerun_week2_benchmark.py --repo "$PWD" --output-dir "$HOME/.local/share/soc-week2/verification-results"
```

Xem [log kho đang có](../artifacts/week-02/benchmark_rerun_verified.json). Bộ nguồn đánh giá có manifest tại evaluation/benchmark_v1_1/reference/data, công cụ đọc trực tiếp bản trong repo.

## Đọc và nhận xét bộ câu hỏi

- [Excel để ghi nhận xét tại sheet 07](../reports/week-02/SOC_Week2_Benchmark_v1_1_Review.xlsx)
- [Câu hỏi, đáp án và SQL](../evaluation/benchmark_v1_1/reference/README.md)
- [Quy tắc chấm](../evaluation/benchmark_v1_1/scoring.md)
- [Báo cáo tuần 2](../reports/week-02/report_week_2.md)

Người kiểm chứng ghi Git commit, ngày chạy, môi trường và giữ log riêng. Người đánh giá kiểm ít nhất 10 ý khác nhau. Các lượt tự kiểm chưa xác nhận kiểm chứng độc lập hoặc phê duyệt.

Cả hai công cụ SQL đều không chấm 12 phản hồi hành vi, không chạy riêng năm SQL đối chứng số 0 và không tự xác nhận nghĩa nghiệp vụ của SQL chuẩn. Chỉ số tổng hợp finding không chứng minh mọi bảng có nội dung giống nhau. Mọi tài liệu đáp án, nhãn và tập nghiệm thu phải nằm ngoài ngữ cảnh agent và chỉ mục truy hồi.
