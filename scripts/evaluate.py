
import json
import sys
from datetime import datetime
from pathlib import Path
from statistics import mean, median

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.database import connect


def normalize_timestamp(value):
    return datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )


def percentage(value):
    return f"{value * 100:.2f}%"


def main():
    truth_path = ROOT / "data" / "samples" / "ground_truth.json"

    if not truth_path.exists():
        raise SystemExit("Ground truth missing. Generate sample data first.")

    truth = json.loads(truth_path.read_text(encoding="utf-8"))

    with connect() as db:
        events = db.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        alerts = [
            dict(row)
            for row in db.execute("SELECT * FROM alerts")
        ]

        cases = [
            dict(row)
            for row in db.execute("SELECT * FROM cases")
        ]

        runs = [
            dict(row)
            for row in db.execute("SELECT * FROM agent_runs")
        ]

        event_rows = {
            row["id"]: dict(row)
            for row in db.execute("SELECT * FROM events")
        }

    print("=" * 60)
    print("SENTINELSOC EVALUATION")
    print("=" * 60)

    print(f"Total ingested events: {events}")
    print(f"Expected incidents:    {len(truth)}")
    print(f"Detected alerts:       {len(alerts)}")
    print(f"Total cases:           {len(cases)}")
    print(f"Investigation runs:    {len(runs)}")

    expected = {
        (
            item["host"],
            normalize_timestamp(item["timestamp"]),
        )
        for item in truth
    }

    matched = set()
    matched_alert_ids = set()
    false_positives = 0

    print("\nDETECTION RESULTS")

    for alert in alerts:
        event_id = alert.get("event_id")

        if event_id not in event_rows:
            raise SystemExit(
                "Alert event reference not found. "
                f"Available alert columns: {list(alert)}"
            )

        event = event_rows[event_id]

        key = (
            event["host"],
            normalize_timestamp(event["timestamp"]),
        )

        if key in expected and key not in matched:
            matched.add(key)
            matched_alert_ids.add(alert["id"])
            result = "TP"
        else:
            false_positives += 1
            result = "FP"

        print(
            f"Alert {alert['id']} | "
            f"{event['host']} | {result}"
        )

    tp = len(matched)
    fp = false_positives
    fn = len(expected - matched)

    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0
    )

    print("\nDETECTION METRICS")
    print(f"True positives:  {tp}")
    print(f"False positives: {fp}")
    print(f"False negatives: {fn}")
    print(f"Precision:       {percentage(precision)}")
    print(f"Recall:          {percentage(recall)}")
    print(f"F1-score:        {percentage(f1)}")

    matched_cases = [
        case for case in cases
        if case["alert_id"] in matched_alert_ids
    ]

    correct = sum(
        case.get("verdict") == "suspicious"
        for case in matched_cases
    )

    triage_rate = correct / tp if tp else 0

    print("\nAI TRIAGE RESULTS")

    for case in matched_cases:
        print(
            f"Case {case['id']} | "
            f"Verdict: {case.get('verdict')} | "
            f"Confidence: {case.get('confidence')}"
        )

    print(f"Correct suspicious verdicts: {correct}/{tp}")
    print(f"Positive-case success rate: {percentage(triage_rate)}")

    successful = [
        run for run in runs
        if run.get("status") == "triaged"
    ]

    durations = [
        run["duration_ms"] / 1000
        for run in successful
        if run.get("duration_ms") is not None
    ]

    tokens = [
        run["token_count"]
        for run in successful
        if run.get("token_count") is not None
    ]

    print("\nAGENT PERFORMANCE")
    print(f"Successful runs: {len(successful)}")
    print(f"Other runs:      {len(runs) - len(successful)}")

    if durations:
        print(f"Mean latency:   {mean(durations):.2f} seconds")
        print(f"Median latency: {median(durations):.2f} seconds")
        print(f"Max latency:    {max(durations):.2f} seconds")

    if tokens:
        print(f"Mean tokens:    {mean(tokens):.0f}")

    print("\nLIMITATIONS")
    print("Synthetic dataset with four planted incidents.")
    print("Detection matching uses host and event timestamp.")
    print("AI evaluation contains positive cases only.")
    print("Generalization to real-world threats is not established.")
    print("=" * 60)


if __name__ == "__main__":
    main()
