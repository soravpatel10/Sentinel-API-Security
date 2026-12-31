from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"

def test_suspicious_query_is_blocked():
    response = client.get("/demo/search", params={"q": "<script>alert(1)</script>"})
    assert response.status_code == 403
    assert response.json()["error"] == "Request blocked by Sentinel"

def test_dashboard_summary_shape():
    response = client.get("/dashboard/summary")
    assert response.status_code == 200
    assert "total_events" in response.json()
