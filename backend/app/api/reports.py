
from datetime import date, datetime, timezone
from html import escape

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse

from ..database import connect


router = APIRouter(
    prefix="/api/reports",
    tags=["Reports"],
)


def safe(value):
    return escape(str(value)) if value is not None else "-"


@router.get("/clients")
def list_clients():
    with connect() as db:
        rows = db.execute("""
            SELECT DISTINCT client
            FROM sources
            ORDER BY client
        """)

        return [row["client"] for row in rows]


@router.get("/dates")
def list_report_dates(client: str):
    with connect() as db:
        rows = db.execute("""
            SELECT DISTINCT substr(e.timestamp, 1, 10) AS day
            FROM events e
            JOIN sources s ON s.id = e.source_id
            WHERE s.client = ?
            ORDER BY day DESC
        """, (client,))

        return [row["day"] for row in rows]


@router.get("/daily", response_class=HTMLResponse)
def daily_report(
    client: str,
    day: date | None = None,
    download: bool = False,
):
    report_day = (
        day or datetime.now(timezone.utc).date()
    ).isoformat()

    with connect() as db:
        exists = db.execute("""
            SELECT 1 FROM sources
            WHERE client = ?
        """, (client,)).fetchone()

        if not exists:
            raise HTTPException(404, "Client not found")

        event_count = db.execute("""
            SELECT COUNT(*)
            FROM events e
            JOIN sources s ON s.id = e.source_id
            WHERE s.client = ?
              AND substr(e.timestamp, 1, 10) = ?
        """, (client, report_day)).fetchone()[0]

        cases = [
            dict(row)
            for row in db.execute("""
                SELECT
                    c.id,
                    c.status,
                    c.assigned_to,
                    c.verdict,
                    c.confidence,
                    c.closing_reason,
                    a.title,
                    a.severity,
                    e.timestamp,
                    e.host,
                    e.username,
                    e.ip,
                    (
                        SELECT analyst_verdict
                        FROM case_reviews
                        WHERE case_id = c.id
                        ORDER BY id DESC
                        LIMIT 1
                    ) AS analyst_verdict
                FROM cases c
                JOIN alerts a ON a.id = c.alert_id
                JOIN events e ON e.id = a.event_id
                JOIN sources s ON s.id = e.source_id
                WHERE s.client = ?
                  AND substr(e.timestamp, 1, 10) = ?
                ORDER BY e.timestamp DESC
            """, (client, report_day))
        ]

    total = len(cases)

    closed = sum(
        case["status"] == "closed"
        for case in cases
    )

    reviewed = sum(
        case["analyst_verdict"] is not None
        for case in cases
    )

    suspicious = sum(
        case["analyst_verdict"] == "suspicious"
        for case in cases
    )

    high_severity = sum(
        case["severity"] == "high"
        for case in cases
    )

    table_rows = []

    for case in cases:
        confidence = (
            f'{case["confidence"] * 100:.1f}%'
            if case["confidence"] is not None
            else "-"
        )

        table_rows.append(f"""
            <tr>
                <td>#{safe(case["id"])}</td>
                <td>{safe(case["title"])}</td>
                <td>{safe(case["severity"])}</td>
                <td>{safe(case["host"])}</td>
                <td>{safe(case["verdict"])}</td>
                <td>{safe(confidence)}</td>
                <td>{safe(case["analyst_verdict"])}</td>
                <td>{safe(case["status"])}</td>
                <td>{safe(case["assigned_to"])}</td>
            </tr>
        """)

    rows = "".join(table_rows)

    if not rows:
        rows = """
            <tr>
                <td colspan="9">
                    No detected alerts for this date.
                </td>
            </tr>
        """

    case_details = []

    for case in cases:
        case_details.append(f"""
            <article>
                <h3>
                    Case #{safe(case["id"])}
                    - {safe(case["title"])}
                </h3>
                <p>Timestamp: {safe(case["timestamp"])}</p>
                <p>Host: {safe(case["host"])}</p>
                <p>User: {safe(case["username"])}</p>
                <p>Source IP: {safe(case["ip"])}</p>
                <p>
                    AI verdict:
                    {safe(case["verdict"])}
                </p>
                <p>
                    Analyst verdict:
                    {safe(case["analyst_verdict"])}
                </p>
                <p>
                    Closing reason:
                    {safe(case["closing_reason"])}
                </p>
            </article>
        """)

    details = "".join(case_details)

    generated = datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    )

    html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport"
          content="width=device-width, initial-scale=1">
    <title>SentinelSOC Daily Security Report</title>
    <style>
        * {{ box-sizing: border-box; }}
        body {{
            font-family: Arial, sans-serif;
            color: #172033;
            background: #f1f5f9;
            margin: 0;
            padding: 32px;
        }}
        main {{
            max-width: 1200px;
            margin: auto;
            background: white;
            padding: 32px;
            border-radius: 10px;
        }}
        header {{
            border-bottom: 3px solid #2563eb;
            padding-bottom: 16px;
        }}
        h1 {{ margin: 0; color: #172554; }}
        h2 {{ margin-top: 32px; }}
        .muted {{ color: #64748b; }}
        .metrics {{
            display: grid;
            grid-template-columns:
                repeat(auto-fit, minmax(140px, 1fr));
            gap: 12px;
            margin: 24px 0;
        }}
        .metric {{
            border: 1px solid #cbd5e1;
            border-radius: 8px;
            padding: 16px;
        }}
        .metric strong {{
            display: block;
            font-size: 28px;
            margin-top: 8px;
        }}
        .table {{ overflow-x: auto; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
        }}
        th, td {{
            border: 1px solid #cbd5e1;
            padding: 10px;
            text-align: left;
            overflow-wrap: anywhere;
        }}
        th {{ background: #e2e8f0; }}
        article {{
            border: 1px solid #cbd5e1;
            border-radius: 6px;
            padding: 16px;
            margin: 12px 0;
        }}
        article p {{ margin: 6px 0; }}
        footer {{
            margin-top: 32px;
            border-top: 1px solid #cbd5e1;
            padding-top: 16px;
            font-size: 12px;
        }}
        @media print {{
            body {{ background: white; padding: 0; }}
            main {{ padding: 0; }}
            article {{ break-inside: avoid; }}
        }}
    </style>
</head>
<body>
<main>
    <header>
        <h1>SentinelSOC</h1>
        <p>Daily Security Operations Report</p>
        <p>Client: <strong>{safe(client)}</strong></p>
        <p>Reporting date (UTC): {safe(report_day)}</p>
    </header>

    <section class="metrics">
        <div class="metric">
            Events ingested
            <strong>{event_count:,}</strong>
        </div>
        <div class="metric">
            Detected alerts
            <strong>{total}</strong>
        </div>
        <div class="metric">
            High severity
            <strong>{high_severity}</strong>
        </div>
        <div class="metric">
            Analyst reviewed
            <strong>{reviewed}</strong>
        </div>
        <div class="metric">
            Confirmed suspicious
            <strong>{suspicious}</strong>
        </div>
        <div class="metric">
            Closed cases
            <strong>{closed}</strong>
        </div>
    </section>

    <h2>Executive Summary</h2>
    <p>
        SentinelSOC processed {event_count:,} events
        and detected {total} security alerts for
        the selected reporting date.
        {reviewed} cases have received analyst verdicts,
        and {closed} cases are closed.
        {total - closed} cases remain open.
    </p>

    <h2>Security Alert Register</h2>

    <div class="table">
        <table>
            <thead>
                <tr>
                    <th>Case</th>
                    <th>Alert</th>
                    <th>Severity</th>
                    <th>Host</th>
                    <th>AI Verdict</th>
                    <th>AI Confidence</th>
                    <th>Analyst Verdict</th>
                    <th>Status</th>
                    <th>Assigned To</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </div>

    <h2>Case Details</h2>
    {details or "<p>No cases for this date.</p>"}

    <footer>
        <p>Generated locally by SentinelSOC.</p>
        <p>Generated at: {safe(generated)}</p>
        <p>
            AI verdicts are recommendations.
            Final decisions remain with human analysts.
            Confidence is model-reported, not a calibrated
            probability of correctness.
        </p>
        <p>
            Case statuses reflect their current state
            at the time this report was generated.
        </p>
    </footer>
</main>
</body>
</html>
"""

    headers = {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": (
            "default-src 'none'; style-src 'unsafe-inline'"
        ),
    }

    if download:
        headers["Content-Disposition"] = (
            f'attachment; filename="sentinelsoc-{report_day}.html"'
        )

    return HTMLResponse(
        content=html,
        headers=headers,
    )
