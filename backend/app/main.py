
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from app.detector import inspect_request
from app.limiter import RateLimiter
from app.store import add_event, list_events, summary


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

app = FastAPI(
    title="Sentinel API Security Platform",
    version="0.1.0",
    description="Defensive API request inspection and security-event monitoring MVP."
)

limiter = RateLimiter(
    limit=30,
    window_seconds=60
)


# --------------------------------------------------
# CORS CONFIGURATION
# --------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --------------------------------------------------
# SECURITY MIDDLEWARE
# --------------------------------------------------

@app.middleware("http")
async def security_middleware(request: Request, call_next):

    # Dashboard and health endpoints are exempt
    # from request inspection and rate limiting.
    exempt_paths = {
        "/",
        "/health",
        "/dashboard/summary",
        "/dashboard/events"
    }

    if request.url.path in exempt_paths:
        return await call_next(request)

    client = (
        request.client.host
        if request.client
        else "unknown"
    )

    # Read incoming request body
    body_bytes = await request.body()

    body = body_bytes.decode(
        "utf-8",
        errors="replace"
    )

    # Inspect incoming request
    findings = inspect_request(
        path=request.url.path,
        query=request.url.query,
        body=body,
        user_agent=request.headers.get("user-agent", "")
    )

    # Apply rate limiting
    allowed, remaining = limiter.allow(client)

    # Block suspicious requests
    if findings:

        event = add_event(
            client,
            request.url.path,
            [f.__dict__ for f in findings],
            "blocked"
        )

        return JSONResponse(
            status_code=403,
            content={
                "error": "Request blocked by Sentinel",
                "event": event,
                "remaining_requests": remaining
            }
        )

    # Block requests exceeding rate limits
    if not allowed:

        event = add_event(
            client,
            request.url.path,
            [],
            "rate_limited"
        )

        return JSONResponse(
            status_code=429,
            content={
                "error": "Rate limit exceeded",
                "event": event
            }
        )

    # Allow legitimate requests
    response = await call_next(request)

    response.headers["X-Sentinel-Status"] = "monitored"
    response.headers["X-RateLimit-Remaining"] = str(remaining)

    add_event(
        client,
        request.url.path,
        [],
        "allowed"
    )

    return response


# --------------------------------------------------
# API ROUTES
# --------------------------------------------------

@app.get("/")
async def root():

    return {
        "service": "Sentinel",
        "status": "running",
        "docs": "/docs"
    }


@app.get("/health")
async def health():

    return {
        "status": "healthy"
    }


@app.get("/demo/search")
async def demo_search(q: str = "hello"):

    return {
        "message": "Request passed Sentinel inspection",
        "query": q
    }


# --------------------------------------------------
# DASHBOARD ROUTES
# --------------------------------------------------

@app.get("/dashboard/summary")
async def dashboard_summary():

    return summary()


@app.get("/dashboard/events")
async def dashboard_events(limit: int = 50):

    return {
        "events": list_events(
            max(1, min(limit, 100))
        )
    }
