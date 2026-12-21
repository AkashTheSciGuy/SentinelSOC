import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from scripts.generate_events import generate
from app.database import connect
from app.pipeline import ingest,detect

def test_sample_pipeline(tmp_path):
    assert generate(tmp_path)==20000
    with connect(tmp_path/'test.db') as db:
        ingest(db,tmp_path);detect(db)
        ingest(db,tmp_path);detect(db)
        for table,count in [('events',20000),('alerts',2),('cases',2),('alert_evidence',12)]:
            assert db.execute(f'SELECT count(*) FROM {table}').fetchone()[0]==count
        assert {r[0] for r in db.execute('SELECT e.host FROM alerts a JOIN events e ON e.id=a.event_id')}=={'linux-office','win-office'}
