-- SOC AI Copilot
-- Week 1 - Step 9.4
-- Historical ticket snapshots
-- Source: UCI Incident Event Log
-- Grain: one ticket per snapshot_date
-- Coverage: February 2016 through January 2017

CREATE VIEW IF NOT EXISTS soc_warehouse.v_ticket_snapshot
SQL SECURITY INVOKER
AS
SELECT
    snapshot_date,
    ticket_id,
    tupleElement(latest_event, 1) AS event_id,
    tupleElement(latest_event, 2) AS status,
    tupleElement(latest_event, 3) AS active,
    tupleElement(latest_event, 4) AS priority,
    tupleElement(latest_event, 5) AS impact,
    tupleElement(latest_event, 6) AS urgency,
    tupleElement(latest_event, 7) AS category,
    tupleElement(latest_event, 8) AS subcategory,
    tupleElement(latest_event, 9) AS assignment_group,
    tupleElement(latest_event, 10) AS assigned_to,
    tupleElement(latest_event, 11) AS reopen_count,
    tupleElement(latest_event, 12) AS reassignment_count,
    tupleElement(latest_event, 13) AS update_count,
    tupleElement(latest_event, 14) AS opened_at,
    tupleElement(latest_event, 15) AS updated_at
FROM
(
    SELECT
        calendar.snapshot_date AS snapshot_date,
        events.ticket_id AS ticket_id,

        argMax(
            tuple(
                events.event_id,
                events.status,
                events.active,
                events.priority,
                events.impact,
                events.urgency,
                events.category,
                events.subcategory,
                events.assignment_group,
                events.assigned_to,
                events.reopen_count,
                events.reassignment_count,
                events.update_count,
                events.opened_at,
                events.updated_at
            ),
            tuple(
                events.updated_at,
                events.update_count,
                events.event_id
            )
        ) AS latest_event

    FROM soc_warehouse.fact_ticket_events AS events

    CROSS JOIN
    (
        SELECT
            toDate(
                toLastDayOfMonth(
                    addMonths(
                        toDate('2016-02-01'),
                        toInt32(number)
                    )
                )
            ) AS snapshot_date

        FROM numbers(12)
    ) AS calendar

    WHERE events.updated_at <
        toDateTime64(
            addDays(calendar.snapshot_date, 1),
            6,
            'UTC'
        )

    GROUP BY
        calendar.snapshot_date,
        events.ticket_id
);