
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, HttpUrl

from app.detector import inspect_request
from app.limiter import RateLimiter
from app.store import (
    init_db,
    add_event,
    list_events,
    summary,
    get_policies,
    update_policy,
    get_rate_settings,
    update_rate_settings,
    list_apis,
    create_api,
    delete_api,
    create_agent,
    heartbeat,
    list_agents,
    delete_agent,
)


@asynccontextmanager
async def lifespan(app):
    init_db()
    yield


app = FastAPI(
    title="Sentinel API Security Platform",
    version="1.0.0",
    description="Defensive API request inspection and security monitoring MVP.",
    lifespan=lifespan,
)

limiter = RateLimiter()

origins = [
    x.strip()
    for x in os.getenv(
        "CORS_ORIGINS",
        "http://localhost:5173,https://sentinel-api-security.vercel.app"
    ).split(",")
    if x.strip()
]


# --------------------------------
# Security Middleware
# --------------------------------

@app.middleware("http")
async def security_middleware(request: Request, call_next):

    exempt = {
        "/",
        "/health",
        "/dashboard/summary",
        "/dashboard/events",
        "/dashboard/policies",
        "/dashboard/rate-settings",
        "/dashboard/apis",
        "/dashboard/agents",
        "/docs",
        "/openapi.json",
        "/redoc",
    }

    if (
        request.url.path in exempt
        or request.url.path.startswith("/agents/heartbeat")
    ):
        return await call_next(request)

    client = request.client.host if request.client else "unknown"

    body_bytes = await request.body()
    body = body_bytes.decode("utf-8", errors="replace")

    findings = inspect_request(
        request.url.path,
        request.url.query,
        body,
        request.headers.get("user-agent", ""),
    )

    settings = get_rate_settings()

    limiter.configure(
        settings["limit"],
        settings["window_seconds"],
    )

    allowed, remaining = limiter.allow(client)

    if findings:
        event = add_event(
            client,
            request.url.path,
            [f.__dict__ for f in findings],
            "blocked",
        )

        return JSONResponse(
            status_code=403,
            content={
                "error": "Request blocked by Sentinel",
                "event": event,
                "remaining_requests": remaining,
            },
        )

    if not allowed:
        event = add_event(
            client,
            request.url.path,
            [],
            "rate_limited",
        )

        return JSONResponse(
            status_code=429,
            content={
                "error": "Rate limit exceeded",
                "event": event,
            },
        )

    response = await call_next(request)

    response.headers["X-Sentinel-Status"] = "monitored"
    response.headers["X-RateLimit-Remaining"] = str(remaining)

    add_event(
        client,
        request.url.path,
        [],
        "allowed",
    )

    return response


# --------------------------------
# CORS Middleware
# Register AFTER security middleware
# --------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --------------------------------
# Request Models
# --------------------------------

class ApiInput(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    base_url: HttpUrl
    environment: str = Field(
        default="production",
        pattern="^(production|staging|development)$",
    )


class AgentInput(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    environment: str = Field(default="production", max_length=40)
    version: str = Field(default="1.0.0", max_length=30)


class PolicyInput(BaseModel):
    enabled: bool


class RateInput(BaseModel):
    limit: int = Field(ge=1, le=10000)
    window_seconds: int = Field(ge=1, le=3600)


class HeartbeatInput(BaseModel):
    token: str


# --------------------------------
# General Routes
# --------------------------------

@app.get("/")
def root():
    return {
        "service": "Sentinel",
        "status": "running",
        "version": "1.0.0",
        "docs": "/docs",
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/demo/search")
def demo_search(q: str = "hello"):
    return {
        "message": "Request passed Sentinel inspection",
        "query": q,
    }


# --------------------------------
# Dashboard Routes
# --------------------------------

@app.get("/dashboard/summary")
def dashboard_summary():
    return summary()


@app.get("/dashboard/events")
def dashboard_events(limit: int = 100):
    return {
        "events": list_events(max(1, min(limit, 500)))
    }


@app.get("/dashboard/policies")
def policies():
    return {
        "policies": get_policies(),
        "rate_limit": get_rate_settings(),
    }


@app.patch("/dashboard/policies/{policy_id}")
def set_policy(policy_id: str, payload: PolicyInput):
    item = update_policy(policy_id, payload.enabled)

    if not item:
        raise HTTPException(404, "Policy not found")

    return item


@app.put("/dashboard/rate-settings")
def set_rate(payload: RateInput):
    return update_rate_settings(
        payload.limit,
        payload.window_seconds,
    )


# --------------------------------
# Protected APIs
# --------------------------------

@app.get("/dashboard/apis")
def apis():
    return {"apis": list_apis()}


@app.post("/dashboard/apis", status_code=201)
def add_api(payload: ApiInput):
    return create_api(
        payload.name,
        str(payload.base_url),
        payload.environment,
    )


@app.delete("/dashboard/apis/{api_id}")
def remove_api(api_id: str):
    if not delete_api(api_id):
        raise HTTPException(404, "API not found")

    return {"deleted": True}


# --------------------------------
# Agents
# --------------------------------

@app.get("/dashboard/agents")
def agents():
    return {"agents": list_agents()}


@app.post("/dashboard/agents", status_code=201)
def register_agent(payload: AgentInput):
    return create_agent(
        payload.name,
        payload.environment,
        payload.version,
    )


@app.post("/agents/heartbeat")
def agent_heartbeat(payload: HeartbeatInput):
    item = heartbeat(payload.token)

    if not item:
        raise HTTPException(401, "Invalid agent token")

    return {
        "status": "ok",
        "agent": item,
    }


@app.delete("/dashboard/agents/{agent_id}")
def remove_agent(agent_id: str):
    if not delete_agent(agent_id):
        raise HTTPException(404, "Agent not found")

    return {"deleted": True}
