import json
import sys
from pathlib import Path

# Make project-root scripts accessible.
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import database
from app.agent import investigate
from app.pipeline import ingest, detect
from scripts.generate_events import generate

def test_agent(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB", tmp_path / "test.db")

    generate(tmp_path)

    with database.connect() as db:
        ingest(db, tmp_path)
        detect(db)

    def chat(payload):
        # Phase 1: Model selects investigation tools.
        if "format" not in payload:
            return {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "function": {
                                "name": "log_search",
                                "arguments": {},
                            }
                        }
                    ],
                }
            }

        # Phase 2: Model returns a structured verdict.
        data = json.loads(payload["messages"][1]["content"])
        records = data["investigation_results"]["log_search"]

        return {
            "message": {
                "role": "assistant",
                "content": json.dumps({
                    "verdict": "suspicious",
                    "confidence": 0.8,
                    "summary": "Test proposal",
                    "evidence_ids": [records[0]["id"]],
                }),
            }
        }

    # Verify successful investigation.
    result = investigate(1, chat)

    assert result["status"] == "triaged"
    assert result["verdict"] == "suspicious"
    assert result["confidence"] == 0.8

    assert any(
        entry["type"] == "tool"
        and entry["name"] == "log_search"
        for entry in result["trace"]
    )

    assert any(
        entry["type"] == "conclusion"
        for entry in result["trace"]
    )

    # Simulate an unavailable or unresponsive model.
    def failing_chat(payload):
        raise TimeoutError("Simulated model timeout")

    # Verify safe fallback.
    failed_result = investigate(2, failing_chat)

    assert failed_result["status"] == "untriaged"
    assert failed_result["verdict"] is None
    assert failed_result["confidence"] is None

    assert any(
        entry["type"] == "error"
        for entry in failed_result["trace"]
    )

    # Verify that both investigation runs were persisted.
    with database.connect() as db:
        runs = db.execute(
            "SELECT status, trace FROM agent_runs ORDER BY id"
        ).fetchall()

        assert len(runs) == 2
        assert runs[0]["status"] == "triaged"
        assert runs[1]["status"] == "untriaged"

        assert json.loads(runs[0]["trace"])
        assert json.loads(runs[1]["trace"])