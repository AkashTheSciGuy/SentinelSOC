from fastapi import FastAPI, HTTPException
from .database import connect
app = FastAPI(title='SentinelSOC')

@app.get('/api/health')
def health():
    with connect() as db:
        return {'status':'ok','events':db.execute('SELECT count(*) FROM events').fetchone()[0]}

@app.get('/api/alerts')
def alerts():
    with connect() as db:
        return [dict(r) for r in db.execute('SELECT a.*,e.timestamp,e.host,e.username,e.ip,c.status FROM alerts a JOIN events e ON e.id=a.event_id JOIN cases c ON c.alert_id=a.id ORDER BY e.timestamp DESC')]

@app.get('/api/alerts/{alert_id}/evidence')
def evidence(alert_id:int):
    with connect() as db:
        if not db.execute('SELECT 1 FROM alerts WHERE id=?',(alert_id,)).fetchone(): raise HTTPException(404,'Alert not found')
        return [dict(r) for r in db.execute('SELECT e.*,s.name AS source FROM alert_evidence ae JOIN events e ON e.id=ae.event_id JOIN sources s ON s.id=e.source_id WHERE ae.alert_id=? ORDER BY e.timestamp',(alert_id,))]

from .agent import investigate
import json

@app.post('/api/alerts/{alert_id}/triage')
def triage(alert_id:int):
    try: return investigate(alert_id)
    except LookupError: raise HTTPException(404,'Alert not found')

@app.get('/api/alerts/{alert_id}/runs')
def runs(alert_id:int):
    with connect() as db:
        return [dict(r,trace=json.loads(r['trace'])) for r in db.execute('SELECT r.* FROM agent_runs r JOIN cases c ON c.id=r.case_id WHERE c.alert_id=? ORDER BY r.id DESC',(alert_id,))]
