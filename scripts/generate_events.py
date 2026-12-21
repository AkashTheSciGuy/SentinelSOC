import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def generate(out):
    out.mkdir(parents=True, exist_ok=True)
    start = datetime(2026, 12, 21, tzinfo=timezone.utc)
    linux, windows, truth = [], [], []
    for i in range(20000):
        ts = (start + timedelta(seconds=i)).isoformat()
        host = 'linux-office' if i % 2 == 0 else 'win-office'
        user, ip, kind = 'employee', '192.0.2.10', 'login_success'
        if 100 <= i <= 110 and i % 2 == 0:
            user, ip = 'alice', '198.51.100.20'
            kind = 'login_failure' if i < 110 else 'login_success'
        if 201 <= i <= 211 and i % 2 == 1:
            user, ip = 'bob', '198.51.100.21'
            kind = 'login_failure' if i < 211 else 'login_success'
        if i == 301: kind, user = 'admin_created', 'new-admin'
        if i == 303: kind = 'powershell_suspicious'
        if i % 2 == 0:
            if i % 10 == 0 and not 100 <= i <= 110:
                line = f'{ts} {host} systemd[1]: Started scheduled maintenance'
            else:
                action = 'Failed' if kind == 'login_failure' else 'Accepted'
                line = f'{ts} {host} sshd[123]: {action} password for {user} from {ip} port 2222 ssh2'
            linux.append(line)
        else:
            eid = {'login_success':4624,'login_failure':4625,'admin_created':4732,'powershell_suspicious':4688}[kind]
            event = {'TimeCreated':ts,'Computer':host,'EventID':eid,'EventData':{'TargetUserName':user,'IpAddress':ip}}
            if eid == 4732: event['EventData'].update(TargetUserName='Administrators', MemberName=user, TargetSid='S-1-5-32-544')
            if eid == 4688: event['EventData'].update(NewProcessName='powershell.exe',CommandLine='powershell.exe -EncodedCommand SYNTHETIC_TEST')
            windows.append(event)
        if i in (110,211,301,303): truth.append({'timestamp':ts,'host':host,'kind': 'brute_force_success' if i in (110,211) else kind})
    (out/'linux.log').write_text('\n'.join(linux)+'\n', encoding='utf-8')
    (out/'windows.json').write_text(json.dumps(windows,indent=2),encoding='utf-8')
    (out/'ground_truth.json').write_text(json.dumps(truth,indent=2),encoding='utf-8')
    return len(linux)+len(windows)

if __name__ == '__main__': print(f'Generated {generate(ROOT / "data" / "samples")} events')
