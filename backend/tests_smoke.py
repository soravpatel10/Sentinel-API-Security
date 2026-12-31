"""Run with: python tests_smoke.py (after installing backend requirements)."""
import os, tempfile
os.environ["SENTINEL_DB_PATH"] = tempfile.mktemp(suffix=".db")
from fastapi.testclient import TestClient
from app.main import app

with TestClient(app) as client:
    assert client.get("/health").json() == {"status": "healthy"}
    assert client.get("/dashboard/summary").status_code == 200
    assert client.get("/demo/search?q=ordinary").status_code == 200
    assert client.get("/demo/search?q=%27%20OR%20%271%27=%271").status_code == 403
    api = client.post("/dashboard/apis", json={"name":"Smoke API","base_url":"https://api.example.com","environment":"staging"})
    assert api.status_code == 201
    agent = client.post("/dashboard/agents", json={"name":"Smoke Agent","environment":"staging","version":"1.0"})
    assert agent.status_code == 201
    assert client.post("/agents/heartbeat", json={"token":agent.json()["token"]}).status_code == 200
    assert client.patch("/dashboard/policies/SQLI-001", json={"enabled":False}).json()["enabled"] is False
    assert client.put("/dashboard/rate-settings", json={"limit":20,"window_seconds":90}).json()["limit"] == 20
print("Sentinel backend smoke tests passed.")
