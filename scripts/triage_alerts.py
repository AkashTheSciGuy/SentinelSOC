import json
import urllib.request
BASE='http://127.0.0.1:8000/api/alerts'
with urllib.request.urlopen(BASE,timeout=10) as response:
    alerts=json.load(response)
for alert in alerts:
    request=urllib.request.Request(f"{BASE}/{alert['id']}/triage",method='POST')
    with urllib.request.urlopen(request,timeout=150) as response:
        result=json.load(response)
    print(alert['id'],alert['title'],result['status'],result['verdict'],flush=True)
