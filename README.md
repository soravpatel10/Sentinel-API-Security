# Sentinel – Intelligent API Security Platform

A lightweight API security monitoring platform designed to inspect incoming HTTP requests, detect suspicious activity, enforce rate limits, and provide centralized security monitoring.

**Live Application:** https://sentinel-api-security.vercel.app  
**Backend API:** https://sentinel-api-security.onrender.com  
**API Documentation:** https://sentinel-api-security.onrender.com/docs  
**GitHub Repository:** https://github.com/soravpatel10/Sentinel-API-Security

---

## Overview

Sentinel is a defensive API security platform that monitors and inspects incoming HTTP requests before they reach application endpoints.

It identifies potentially malicious request patterns, blocks suspicious traffic, applies configurable rate limits, and records security events through a centralized dashboard.

The platform provides visibility into API security activity through an interactive web interface.

## Key Features

### Request Inspection
- Real-time inspection of incoming API requests.
- SQL Injection detection.
- Cross-Site Scripting (XSS) detection.
- Path Traversal detection.
- Suspicious User-Agent detection.

### Threat Protection
- Automatically blocks requests matching enabled detection rules.
- Returns HTTP 403 for blocked requests.
- Configurable rate limiting.
- Returns HTTP 429 when rate limits are exceeded.

### Security Dashboard
- Overview of allowed and blocked requests.
- Security event monitoring.
- Detection category statistics.
- Centralized security activity visibility.

### API Management
- Register protected API endpoints.
- Manage API inventory.
- Delete registered APIs.
- Configure API environments.

### Agent Management
- Register monitoring agents.
- Track agent status through heartbeat endpoints.
- Manage registered agents.

### Security Policies
- Enable or disable detection policies.
- Configure rate limits.
- Manage security settings through the dashboard.

### Analytics
- Visualize request activity.
- Monitor blocked and allowed traffic.
- Review security trends and detection categories.

## System Architecture

```text
                 Incoming HTTP Request
                          |
                          v
                  Sentinel Backend
                     (FastAPI)
                          |
                          v
                 Security Middleware
                          |
                          v
                  Request Inspection
                          |
              +-----------+-----------+
              |                       |
              v                       v
        Threat Detected          No Threat
              |                       |
              v                       v
        Block Request            Rate Limiter
          HTTP 403                    |
                              +-------+-------+
                              |               |
                              v               v
                         Rate Exceeded      Allowed
                           HTTP 429           |
                                              v
                                       API Endpoint
                                              |
                                              v
                                      Event Logging
                                              |
                                              v
                                      SQLite Database
                                              |
                                              v
                                      Web Dashboard
```

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React.js |
| Frontend Build Tool | Vite |
| Backend | Python, FastAPI |
| Database | SQLite |
| Data Validation | Pydantic |
| API Communication | REST API |
| Frontend Hosting | Vercel |
| Backend Hosting | Render |
| Version Control | Git and GitHub |

## Project Structure

```text
Sentinel-API-Security/
│
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── detector.py
│   │   ├── limiter.py
│   │   └── store.py
│   │
│   ├── requirements.txt
│   └── tests_smoke.py
│
├── frontend/
│   ├── src/
│   ├── public/
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
│
└── README.md
```

## Getting Started

### Prerequisites

- Python 3.9 or higher
- Node.js and npm
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/soravpatel10/Sentinel-API-Security.git

cd Sentinel-API-Security
```

### 2. Backend Setup

Navigate to the backend directory:

```bash
cd backend
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv

source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Start the FastAPI server:

```bash
uvicorn app.main:app --reload
```

Backend will run at:

`http://127.0.0.1:8000`

API documentation:

`http://127.0.0.1:8000/docs`

### 3. Frontend Setup

Open another terminal:

```bash
cd frontend
```

Install dependencies:

```bash
npm install
```

Create a `.env` file inside the frontend directory:

```env
VITE_API_BASE_URL=http://127.0.0.1:8000
```

Start the development server:

```bash
npm run dev
```

Frontend will be available at:

`http://localhost:5173`

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Backend health check |
| GET | `/demo/search` | Request inspection demo |
| GET | `/dashboard/summary` | Dashboard statistics |
| GET | `/dashboard/events` | Security event records |
| GET | `/dashboard/policies` | Retrieve security policies |
| PATCH | `/dashboard/policies/{policy_id}` | Update a policy |
| PUT | `/dashboard/rate-settings` | Update rate-limit settings |
| GET | `/dashboard/apis` | List registered APIs |
| POST | `/dashboard/apis` | Register an API |
| DELETE | `/dashboard/apis/{api_id}` | Delete an API |
| GET | `/dashboard/agents` | List registered agents |
| POST | `/dashboard/agents` | Register an agent |
| POST | `/agents/heartbeat` | Agent heartbeat |
| DELETE | `/dashboard/agents/{agent_id}` | Delete an agent |

## Security Testing

Sentinel includes request-inspection presets to demonstrate its detection capabilities.

| Test Case | Expected Result |
|---|---|
| Normal Request | Allowed |
| SQL Injection | Blocked |
| Cross-Site Scripting | Blocked |
| Path Traversal | Blocked |
| Excessive Requests | Rate Limited |

Example XSS test:

```http
GET /demo/search?q=<script>alert(1)</script>
```

Expected response:

```json
{
  "error": "Request blocked by Sentinel",
  "event": {
    "action": "blocked"
  }
}
```

Blocked requests return HTTP `403`.

## Deployment

Sentinel is deployed using the following services:

| Service | Platform |
|---|---|
| Frontend | Vercel |
| Backend | Render |
| Source Code | GitHub |

**Live Application:** https://sentinel-api-security.vercel.app

**Backend API:** https://sentinel-api-security.onrender.com

**Interactive API Documentation:** https://sentinel-api-security.onrender.com/docs

## Security Considerations

- CORS is configured to allow specified frontend origins.
- Incoming requests are inspected before protected application routes execute.
- Rate limiting helps control excessive requests.
- Security events are recorded for monitoring and analysis.
- This project is an educational MVP and should undergo additional security testing before production use.
- Dashboard management endpoints require additional authentication and access-control hardening before public production exposure.

## Future Improvements

- JWT-based authentication and role-based access control.
- Advanced threat detection using machine learning.
- Distributed rate limiting.
- API traffic visualization and anomaly detection.
- Automated security alerts.
- Improved detection accuracy and false-positive reduction.
- Persistent production database infrastructure.

## Author

**Sorav Patel**

Computer Science and Engineering Student

GitHub: [@soravpatel10](https://github.com/soravpatel10)

---

**Sentinel — Inspect. Detect. Protect.**