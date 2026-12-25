
import json
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, ConfigDict

from ..database import connect


router = APIRouter(prefix="/api/cases", tags=["Cases"])

Verdict = Literal["suspicious", "benign", "inconclusive"]


class InputModel(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )


class Assignment(InputModel):
    analyst: str = Field(min_length=1, max_length=100)
    assigned_to: str = Field(min_length=1, max_length=100)


class Comment(InputModel):
    analyst: str = Field(min_length=1, max_length=100)
    comment: str = Field(min_length=1, max_length=4000)


class Review(InputModel):
    analyst: str = Field(min_length=1, max_length=100)
    action: Literal["accept", "override", "manual"]
    verdict: Verdict | None = None
    reason: str | None = Field(default=None, max_length=2000)


class Closure(InputModel):
    analyst: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=2000)


CASE_QUERY = """
SELECT
    c.*,
    a.title,
    a.severity,
    a.rule_id,
    e.timestamp,
    e.host,
    e.username,
    e.ip,
    s.client,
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
"""


def require_case(db, case_id, writable=False):
    row = db.execute(
        CASE_QUERY + " WHERE c.id = ?",
        (case_id,),
    ).fetchone()

    if row is None:
        raise HTTPException(404, "Case not found")

    if writable and row["status"] == "closed":
        raise HTTPException(409, "Case is already closed")

    return dict(row)


def history(db, case_id, actor, action, details):
    db.execute(
        """
        INSERT INTO case_history(
            case_id, actor, action, details
        )
        VALUES (?, ?, ?, ?)
        """,
        (
            case_id,
            actor,
            action,
            json.dumps(details),
        ),
    )


@router.get("")
def list_cases():
    with connect() as db:
        return [
            dict(row)
            for row in db.execute(
                CASE_QUERY + " ORDER BY e.timestamp DESC"
            )
        ]


@router.get("/{case_id}")
def case_detail(case_id: int):
    with connect() as db:
        case = require_case(db, case_id)

        evidence = db.execute(
            """
            SELECT e.*, s.name AS source
            FROM alert_evidence ae
            JOIN events e ON e.id = ae.event_id
            JOIN sources s ON s.id = e.source_id
            WHERE ae.alert_id = ?
            ORDER BY e.timestamp, e.id
            """,
            (case["alert_id"],),
        )

        case["evidence"] = [dict(row) for row in evidence]

        runs = db.execute(
            """
            SELECT *
            FROM agent_runs
            WHERE case_id = ?
            ORDER BY id DESC
            """,
            (case_id,),
        )

        case["runs"] = []

        for row in runs:
            run = dict(row)

            try:
                run["trace"] = json.loads(run["trace"] or "[]")
            except (ValueError, TypeError):
                run["trace"] = []
                run["trace_error"] = "Invalid stored trace"

            case["runs"].append(run)

        for table, key in (
            ("case_comments", "comments"),
            ("case_reviews", "reviews"),
            ("case_history", "history"),
        ):
            rows = db.execute(
                f"""
                SELECT * FROM {table}
                WHERE case_id = ?
                ORDER BY id DESC
                """,
                (case_id,),
            )

            case[key] = [dict(row) for row in rows]

        for entry in case["history"]:
            entry["details"] = json.loads(entry["details"])

        return case


@router.post("/{case_id}/assign")
def assign_case(case_id: int, body: Assignment, request: Request):
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        case = require_case(db, case_id, writable=True)

        db.execute(
            "UPDATE cases SET assigned_to = ? WHERE id = ?",
            (body.assigned_to, case_id),
        )

        history(
            db,
            case_id,
            request.state.analyst,
            "assigned",
            {
                "previous": case["assigned_to"],
                "assigned_to": body.assigned_to,
            },
        )

    return {"status": "ok", "case_id": case_id}


@router.post("/{case_id}/comments", status_code=201)
def add_comment(case_id: int, body: Comment, request: Request):
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        require_case(db, case_id, writable=True)

        comment_id = db.execute(
            """
            INSERT INTO case_comments(
                case_id, author, comment
            )
            VALUES (?, ?, ?)
            """,
            (case_id, request.state.analyst, body.comment),
        ).lastrowid

        history(
            db,
            case_id,
            request.state.analyst,
            "comment_added",
            {"comment_id": comment_id},
        )

    return {
        "status": "ok",
        "comment_id": comment_id,
    }


@router.post("/{case_id}/review")
def review_case(case_id: int, body: Review, request: Request):
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        case = require_case(db, case_id, writable=True)

        ai_verdict = case["verdict"]

        run = db.execute(
            """
            SELECT id
            FROM agent_runs
            WHERE case_id = ?
              AND status = 'triaged'
            ORDER BY id DESC
            LIMIT 1
            """,
            (case_id,),
        ).fetchone()

        if body.action == "accept":
            if not ai_verdict or run is None:
                raise HTTPException(
                    409,
                    "No successful AI verdict to accept",
                )

            if body.verdict and body.verdict != ai_verdict:
                raise HTTPException(
                    422,
                    "Accepted verdict must match AI verdict",
                )

            verdict = ai_verdict

        elif body.action == "override":
            if not ai_verdict or run is None:
                raise HTTPException(
                    409,
                    "No AI verdict to override; use manual review",
                )

            if not body.verdict or not body.reason:
                raise HTTPException(
                    422,
                    "Override requires a verdict and reason",
                )

            if body.verdict == ai_verdict:
                raise HTTPException(
                    422,
                    "Use accept when the verdict is unchanged",
                )

            verdict = body.verdict

        else:
            if not body.verdict or not body.reason:
                raise HTTPException(
                    422,
                    "Manual review requires a verdict and reason",
                )

            verdict = body.verdict

        review_id = db.execute(
            """
            INSERT INTO case_reviews(
                case_id,
                agent_run_id,
                analyst,
                action,
                ai_verdict,
                analyst_verdict,
                reason
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                run["id"] if run and ai_verdict else None,
                request.state.analyst,
                body.action,
                ai_verdict,
                verdict,
                body.reason,
            ),
        ).lastrowid

        db.execute(
            "UPDATE cases SET status = 'reviewed' WHERE id = ?",
            (case_id,),
        )

        history(
            db,
            case_id,
            request.state.analyst,
            "reviewed",
            {
                "review_id": review_id,
                "action": body.action,
                "ai_verdict": ai_verdict,
                "analyst_verdict": verdict,
                "reason": body.reason,
            },
        )

    return {
        "status": "reviewed",
        "case_id": case_id,
        "analyst_verdict": verdict,
    }


@router.post("/{case_id}/close")
def close_case(case_id: int, body: Closure, request: Request):
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        case = require_case(db, case_id, writable=True)

        if not case["analyst_verdict"]:
            raise HTTPException(
                409,
                "An analyst verdict is required before closure",
            )

        db.execute(
            """
            UPDATE cases
            SET status = 'closed', closing_reason = ?
            WHERE id = ?
            """,
            (body.reason, case_id),
        )

        history(
            db,
            case_id,
            request.state.analyst,
            "closed",
            {"reason": body.reason},
        )

    return {"status": "closed", "case_id": case_id}
