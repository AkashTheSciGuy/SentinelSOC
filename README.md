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


# SentinelSOC v1.0.0

A privacy-focused, locally deployed agentic Security Operations
Center (SOC) triage console designed for small offices.

## Overview

SentinelSOC ingests Windows and Linux security logs, detects
suspicious activity using deterministic detection rules, and
investigates alerts using a locally hosted open-weights language
model.

The system assists security analysts without automatically
executing remediation actions or transferring logs to external
AI services.

## Features

- Windows and Linux security log ingestion
- Normalized security event storage
- Rule-based threat detection
- Local AI-powered alert investigation
- Read-only investigation tools
- Evidence-backed verdicts and confidence scores
- Analyst assignment and case management
- Manual verdict acceptance and override
- Case comments and activity history
- Investigation traces and performance metrics
- Daily HTML security reports
- Analyst authentication and session management
- Local service and model health monitoring
- Windows installation scripts
- Docker Compose deployment configuration

## Technology Stack

| Component | Technology |
|-----------|------------|
| Frontend | React, TypeScript, Vite |
| Backend | Python 3.12, FastAPI |
| Database | SQLite |
| AI Runtime | Ollama |
| AI Model | Qwen2.5 3B |
| Authentication | PBKDF2-SHA256, server-side sessions |
| Testing | Pytest |
| Deployment | Windows batch scripts, Docker Compose |
| Version Control | Git |

## Architecture

Windows and Linux Logs
    -> Event Ingestion
    -> SQLite Event Storage
    -> Detection Rules
    -> Alert and Case Creation
    -> Local AI Investigation
    -> Evidence Validation
    -> Analyst Review
    -> Security Reporting

## Prerequisites

- Windows 10 or Windows 11
- Python 3.12
- Node.js 24 and npm
- Ollama
- Sufficient disk space and memory for the local AI model

Internet access is required for initial dependency and model
downloads. Investigations run locally afterward.

## Windows Installation

Open Command Prompt in the project directory.

Run:

    setup.bat

The installer prepares the Python environment, installs frontend
and backend dependencies, configures analyst credentials,
downloads the local AI model, prepares sample data, and runs
automated tests.

Launch the application:

    start.bat

Open:

    http://127.0.0.1:5173

Sign in using the analyst credentials configured during setup.

The Windows launcher uses the Vite development server and is
intended for local assessment and development use.

## Docker Deployment

Docker Desktop with Docker Compose is required.

Configure the local .env file and analyst credentials before
starting the Docker installation script.

    setup-docker.bat

The intended dashboard address is:

    http://127.0.0.1:8080

Docker deployment configuration is included but has not been
validated on a Docker-enabled machine.

## Configuration

Configuration is managed through environment variables.

Copy .env.example to .env when configuring manually.

Available settings include:

- Local database path
- Ollama service URL
- AI model name
- Maximum investigation duration
- Maximum tool calls
- Maximum model turns
- Analyst username
- Analyst password hash
- Session secret
- Session duration

Never commit or distribute the populated .env file.

## Using SentinelSOC

1. Start the application and sign in.
2. Open the alert queue.
3. Select a security case.
4. Inspect the original evidence and event timeline.
5. Run an AI investigation.
6. Review the proposed verdict and confidence.
7. Inspect the investigation trace.
8. Accept or override the proposed verdict.
9. Assign the case and add analyst comments.
10. Close the case with a documented reason.
11. Generate a daily security report.

## Investigation Tools

The local AI agent uses four read-only tools:

- log_search: Retrieves relevant security events.
- ip_reputation: Checks synthetic local IP indicators.
- process_tree: Retrieves recorded process information.
- past_cases: Retrieves earlier related cases.

Tool access is bounded and scoped to the relevant client and host.

AI-generated verdicts are advisory. Human analysts retain final
decision-making authority.

## Sample Dataset

The synthetic dataset contains 20,000 Windows and Linux events
with four planted security incidents:

- Linux brute-force authentication followed by success
- Windows brute-force authentication followed by success
- Administrator group membership modification
- Suspicious encoded PowerShell execution

Generate sample data:

    backend\.venv\Scripts\python.exe scripts\generate_events.py

Load sample data:

    backend\.venv\Scripts\python.exe scripts\load_sample_data.py

Run local investigations:

    backend\.venv\Scripts\python.exe scripts\triage_alerts.py

Run evaluation:

    backend\.venv\Scripts\python.exe scripts\evaluate.py

The local investigation script is intended for trusted operators
with filesystem access to the application and database.

## Evaluation Results

| Metric | Result |
|--------|--------|
| Ingested events | 20,000 |
| Expected incidents | 4 |
| Detected incidents | 4 |
| True positives | 4 |
| False positives | 0 |
| False negatives | 0 |
| Detection precision | 100% |
| Detection recall | 100% |
| Detection F1-score | 100% |
| Correct stored suspicious verdicts | 4/4 |
| Latest investigation success | 3/4 |
| Total investigation attempts | 12 |
| Successful investigation attempts | 8 |
| Cumulative investigation success | 66.67% |
| Mean successful investigation latency | 7.96 seconds |
| Median successful investigation latency | 7.62 seconds |
| Maximum successful investigation latency | 12.20 seconds |
| Mean tokens per successful investigation | 2,926 |
| Automated tests | 31 passed |

Detailed evaluation outputs are available in the reports directory.

## Automated Testing

From the project root:

    cd backend
    .venv\Scripts\python.exe -m pytest -v

Tests cover the ingestion pipeline, investigation agent,
authentication, API protection, and analyst case management.

## Security and Privacy

- Localhost-only native service binding
- Password hashing using PBKDF2-SHA256
- HTTP-only session cookies
- Login rate limiting
- Protected API endpoints
- Input validation
- Origin validation for state-changing requests
- Read-only AI investigation tools
- Evidence identifier validation
- Bounded model requests
- Human-controlled case decisions
- No external AI inference service

SentinelSOC does not automatically block users, execute commands,
terminate processes, or perform remediation.

## Troubleshooting

### Backend connection refused

Ensure the backend is running on port 8000.

### Ollama unavailable

Check:

    ollama list

If necessary, start:

    ollama serve

### Model missing

Download the model:

    ollama pull qwen2.5:3b

### Authentication failure

Stop the application and reconfigure credentials:

    backend\.venv\Scripts\python.exe scripts\setup_auth.py

Restart the backend afterward.

### AI investigation failure

Inspect the investigation trace and model health.

Malformed model output is rejected. A failed reinvestigation
preserves a previously successful case verdict.

### Frontend installation failure

Verify Node.js and npm are installed, then rerun setup.bat.

## Stopping and Uninstalling

For native Windows deployment, close the backend and frontend
terminal windows.

For Docker deployment:

    docker compose down

To uninstall the native application, stop all services and remove
the project directory after backing up any required reports,
configuration, and database files.

Removing Docker volumes or deleting the local database permanently
removes stored application data.

## Known Limitations

- Evaluation uses synthetic logs and four planted incidents.
- AI evaluation includes positive cases only.
- General real-world detection accuracy is not established.
- Small local models may produce invalid structured responses.
- Synthetic IP reputation is not real threat intelligence.
- Process relationships depend on available source log fields.
- Docker deployment has not been independently tested.
- Clean-machine installation has not been independently verified.
- The native frontend launcher uses a development server.
- Authentication is designed for a local single-worker deployment.

This release is an assessment prototype, not a certified
production SOC platform.

## Version

v1.0.0 - Initial assessment release

## Project

Developed for the CEHPoint agentic SOC triage assessment.
