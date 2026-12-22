import json
import re
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
import yaml
from .database import ROOT

SSH = re.compile(r'(Failed|Accepted) password for (?:invalid user )?(\S+) from (\S+) port \d+')
def timestamp(value):
    from datetime import timezone
    dt = datetime.fromisoformat(value.replace('Z','+00:00'))
    if dt.tzinfo is None: raise ValueError('Timestamp must include timezone')
    return dt.astimezone(timezone.utc).isoformat()

def parse_linux(raw):
    ts, host, message = raw.split(' ',2)
    match = SSH.search(message)
    if match:
        action,user,ip = match.groups()
        return timestamp(ts),host,user,ip,'login_failure' if action=='Failed' else 'login_success'
    return timestamp(ts),host,None,None,'system'

def parse_windows(event):
    data = event.get('EventData',{})
    eid = int(event['EventID'])
    kind = {4624:'login_success',4625:'login_failure',4732:'group_member_added',4688:'process_created'}.get(eid,'system')
    return timestamp(event['TimeCreated']),event['Computer'],data.get('TargetUserName'),data.get('IpAddress'),kind

def ingest(db, directory):
    directory = Path(directory)
    for name,kind in [('linux.log','linux'),('windows.json','windows')]:
        db.execute('INSERT OR IGNORE INTO sources(client,name,kind) VALUES(?,?,?)',('sample-office',name,kind))
        sid = db.execute('SELECT id FROM sources WHERE client=? AND name=?',('sample-office',name)).fetchone()[0]
        items = (directory/name).read_text(encoding='utf-8')
        items = items.splitlines() if kind=='linux' else json.loads(items)
        for n,item in enumerate(items,1):
            raw = item if kind=='linux' else json.dumps(item,sort_keys=True)
            parsed = parse_linux(item) if kind=='linux' else parse_windows(item)
            db.execute('INSERT OR IGNORE INTO events(source_id,line_no,timestamp,host,username,ip,kind,raw) VALUES(?,?,?,?,?,?,?,?)',(sid,n,*parsed,raw))

def detect(db):
    rule = yaml.safe_load((ROOT/'rules'/'brute_force.yaml').read_text())
    failures = defaultdict(deque)
    rows = db.execute("SELECT e.*,s.client FROM events e JOIN sources s ON s.id=e.source_id WHERE e.kind IN ('login_failure','login_success') ORDER BY e.timestamp,e.id")
    for event in rows:
        if not event['ip'] or not event['username']: continue
        key = tuple(event[k] for k in ('client','host','username','ip'))
        queue = failures[key]
        now = datetime.fromisoformat(event['timestamp']).timestamp()
        while queue and now-queue[0][0]>rule['window_seconds']: queue.popleft()
        if event['kind']=='login_failure': queue.append((now,event['id'])); continue
        if len(queue)>=rule['threshold']:
            db.execute('INSERT OR IGNORE INTO alerts(rule_id,event_id,severity,title) VALUES(?,?,?,?)',(rule['id'],event['id'],rule['severity'],rule['title']))
            aid = db.execute('SELECT id FROM alerts WHERE rule_id=? AND event_id=?',(rule['id'],event['id'])).fetchone()[0]
            db.executemany('INSERT OR IGNORE INTO alert_evidence VALUES(?,?)',[(aid,eid) for _,eid in queue]+[(aid,event['id'])])
            db.execute('INSERT OR IGNORE INTO cases(alert_id) VALUES(?)',(aid,))
        queue.clear()
    for e in db.execute("SELECT * FROM events WHERE kind IN ('group_member_added','process_created')"):
        data=json.loads(e['raw']).get('EventData',{})
        if e['kind']=='group_member_added' and data.get('TargetSid')=='S-1-5-32-544': rule_id,title='admin_group_added','New administrator group member'
        elif e['kind']=='process_created' and 'powershell' in data.get('NewProcessName','').lower() and '-encodedcommand' in data.get('CommandLine','').lower(): rule_id,title='encoded_powershell','Suspicious encoded PowerShell'
        else: continue
        db.execute('INSERT OR IGNORE INTO alerts(rule_id,event_id,severity,title) VALUES(?,?,?,?)',(rule_id,e['id'],'high',title))
        aid=db.execute('SELECT id FROM alerts WHERE rule_id=? AND event_id=?',(rule_id,e['id'])).fetchone()[0]
        db.execute('INSERT OR IGNORE INTO alert_evidence VALUES(?,?)',(aid,e['id']))
        db.execute('INSERT OR IGNORE INTO cases(alert_id) VALUES(?)',(aid,))
