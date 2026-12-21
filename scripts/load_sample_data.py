import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'backend'))
from app.database import connect
from app.pipeline import ingest,detect
if __name__=='__main__':
    with connect() as db:
        ingest(db,ROOT/'data'/'samples')
        detect(db)
        for table in ('sources','events','alerts','cases','alert_evidence'):
            print(table,db.execute(f'SELECT count(*) FROM {table}').fetchone()[0])
