
from fastapi import FastAPI, HTTPException
from .database import connect
app = FastAPI(title='SentinelSOC')

@app.get("/api/health")
def health():
    import httpx
    from .agent import MODEL, URL

    with connect() as db:
        events = db.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        sources = db.execute(
            "SELECT COUNT(*) FROM sources"
        ).fetchone()[0]

        latest_event = db.execute(
            "SELECT MAX(timestamp) FROM events"
        ).fetchone()[0]

    runtime_status = "offline"
    model_available = False

    try:
        with httpx.Client(
            timeout=3.0,
            trust_env=False,
        ) as client:
            response = client.get(
                URL.rsplit("/", 1)[0] + "/tags"
            )
            response.raise_for_status()

            models = response.json().get("models", [])
            runtime_status = "online"

            model_available = any(
                item.get("name") == MODEL
                for item in models
            )

    except (httpx.HTTPError, ValueError):
        pass

    return {
        "status": "ok",
        "database": "online",
        "events": events,
        "sources": sources,
        "latest_event": latest_event,
        "model": MODEL,
        "runtime_status": runtime_status,
        "model_available": model_available,
    }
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

from .api.cases import router as cases_router

app.include_router(cases_router)

from .api.reports import router as reports_router

app.include_router(reports_router)


from .auth import router as auth_router

app.include_router(auth_router)



from fastapi import Request
from fastapi.responses import JSONResponse
from .auth import get_current_user


PUBLIC_API_PATHS = {
    "/api/auth/login",
    "/api/auth/logout",
}


@app.middleware("http")
async def protect_api(request: Request, call_next):
    path = request.url.path

    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")

        allowed_origins = {
            "http://127.0.0.1:8000",
            "http://localhost:8000",
            "http://127.0.0.1:5173",
            "http://localhost:5173",
	    "http://127.0.0.1:8080",
	    "http://localhost:8080",
        }

        if origin and origin not in allowed_origins:
            return JSONResponse(
                status_code=403,
                content={"detail": "Origin not allowed"},
            )

    if path.startswith("/api/") and path not in PUBLIC_API_PATHS:
        username = get_current_user(request)

        if username is None:
            return JSONResponse(
                status_code=401,
                content={"detail": "Authentication required"},
                headers={"Cache-Control": "no-store"},
            )

        request.state.analyst = username

    response = await call_next(request)

    if path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"

    return response
