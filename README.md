# SentinelSOC — Day 1 development snapshot
Local SOC triage foundation. Not a production release; authentication, agent and packaging are pending. Bind to localhost only.

From repository root in Windows CMD, with backend dependencies installed in backend/.venv:

```
backend\.venv\Scripts\python.exe scripts\generate_events.py
backend\.venv\Scripts\python.exe scripts\load_sample_data.py
cd backend
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In another terminal, from frontend, run `npm install`, `npm run build`, then `npm run dev`. Open the local Vite URL. Click an alert to inspect original evidence. Expected: 20,000 events, two alerts, two untriaged cases, twelve evidence links. Repeated loading of identical sample data is idempotent. Do not use real client logs in this snapshot. See docs/architecture.md for scope and limitations.
