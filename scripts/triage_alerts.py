
"""Run local investigations for unreviewed alerts."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.agent import investigate
from app.database import connect


def main():
    with connect() as db:
        alerts = db.execute(
            """
            SELECT a.id
            FROM alerts a
            JOIN cases c ON c.alert_id = a.id
            WHERE c.status IN ('untriaged', 'triaged')
            ORDER BY a.id
            """
        ).fetchall()

    print(f"Investigating {len(alerts)} alerts...\n")

    successful = 0

    for alert in alerts:
        alert_id = alert["id"]

        result = investigate(alert_id)

        if result["status"] == "triaged":
            successful += 1

        print(
            f"Alert {alert_id} | "
            f"Status: {result['status']} | "
            f"Verdict: {result['verdict']} | "
            f"Confidence: {result['confidence']}"
        )

        for entry in result.get("trace", []):
            if entry.get("type") == "error":
                print(f"  Error: {entry.get('message')}")

    print(f"\nSuccessful investigations: {successful}/{len(alerts)}")


if __name__ == "__main__":
    main()
