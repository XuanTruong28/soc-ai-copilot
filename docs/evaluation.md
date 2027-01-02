> Bản kiểm chứng tuần 1. Xem [quy trình và số liệu sau sửa](verification.md). Phần dưới ghi kế hoạch và số liệu lịch sử khi nộp tuần 1.

# Evaluation Methodology

## Objective

The evaluation measures whether the system selects appropriate
data, applies the correct counting scope and interprets query
results accurately.

Technical validation results must be reported separately from
language model performance.

## Query correctness

A correct numeric answer requires:

- An appropriate fact.
- A valid aggregation.
- Correct dimensions and filters.
- Correct time scope.
- Valid query evidence.
- Correct interpretation of data coverage.

A numerically matching answer produced using an incorrect
business scope is not considered fully correct.

## Diagnostic categories

1. Incorrect fact selection.
2. Incorrect measure or counting grain.
3. Incorrect or missing filter.
4. Incorrect time window.
5. Insufficient data coverage.
6. Verified zero result.

Execution failures and permission errors are recorded separately.

## Planned evaluation dataset

The planned benchmark contains 40 question identities.

Each identity has a complete and a shortened phrasing.

- Development set: 24 question identities.
- Acceptance set: 16 question identities.
- Repetitions: 3 per phrasing and configuration.

Both phrasings of the same identity remain in the same split.

The acceptance set is excluded from development and tuning.

## Fact selection experiment

The baseline presents the available catalog to the model.

The comparison configuration retrieves five candidate facts
using BM25 before model selection.

Catalog sizes are approximately 200 and 1,000 combined
fact and dimension definitions.

The experiment keeps model settings, descriptions, dataset
version and scoring rules fixed across comparable runs.

## Metrics

| Metric | Definition |
|---|---|
| Hit@5 | Questions with at least one accepted fact among five candidates |
| Fact selection accuracy | Correct selected fact divided by applicable questions |
| Answer accuracy | Correct answers divided by evaluated questions |
| Correct refusal | Appropriate refusal when evidence is insufficient |
| Clarification accuracy | Appropriate clarification on ambiguous questions |
| Silent wrong answer rate | Incorrect confident answers without warning |
| Execution error rate | Failed query executions divided by attempted executions |
| Latency | End-to-end elapsed time |
| Token usage | Input and output tokens per request |
| Repeatability | Agreement across repeated executions |

Report absolute counts alongside percentages.

Record latency distributions, regressions and repeated-run variation.

## Validation example

For the frozen synthetic findings, the reference counts are:

- All overdue findings: 6,455.
- Overdue findings with KEV membership: 1,562.
- Difference caused by omitting the KEV filter: 4,893.

These are warehouse reference values, not agent accuracy results.

## Result interpretation

A zero answer requires evidence that the correct population,
filters and time window were examined.

Missing coverage, permission denial and query failures must
remain distinguishable from a verified zero.

## Evaluation status

Language model baseline and comparative results are pending.

No improvement in model accuracy is claimed at this stage.

## Limitations

The evaluation uses selected public records and synthetic assets.
Results cannot establish production performance.
