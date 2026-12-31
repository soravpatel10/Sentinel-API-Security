# Sentinel — Intelligent API Security Platform

A portfolio-grade API security MVP built with FastAPI. Sentinel inspects incoming requests, detects common malicious patterns, applies per-client rate limits, records security events, and exposes a small dashboard API.

## What this MVP demonstrates
- API gateway-style request inspection
- Detection rules for SQL injection, XSS, path traversal, and suspicious user agents
- Per-client rate limiting
- Security event logging and summary metrics
- Automated tests for detection behaviour

> This is a defensive educational project. It is not a production WAF and should not be placed in front of real payment traffic.

## Stack
- Python 3.11+
- FastAPI + Uvicorn
- Pydantic
- Pytest + HTTPX

## Run locally (Mac)
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000/docs

## Try it
Normal request:
```bash
curl "http://127.0.0.1:8000/demo/search?q=hello"
```
Suspicious request (will be blocked):
```bash
curl "http://127.0.0.1:8000/demo/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
```
Dashboard summary:
```bash
curl http://127.0.0.1:8000/dashboard/summary
```

## Project roadmap
1. MVP: request inspection, rule engine, rate limiting, event logs.
2. Persistence: PostgreSQL + SQLAlchemy/Alembic.
3. Authentication: JWT validation and role-based dashboard access.
4. Frontend: React dashboard with live security events.
5. ML extension: anomaly scoring trained on a clearly documented dataset.
6. Deployment: Docker, CI, monitoring, and threat-model documentation.

## Security notes
- Detection is heuristic and can produce false positives/negatives.
- Rate-limit state is in-memory and resets on restart.
- Never log secrets, authorization headers, passwords, or full payment data.
