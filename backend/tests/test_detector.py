from app.detector import inspect_text

def test_detects_xss():
    assert any(f.category == "Cross-Site Scripting"
               for f in inspect_text("<script>alert(1)</script>"))

def test_detects_sqli():
    assert any(f.category == "SQL Injection"
               for f in inspect_text("' OR '1'='1"))

def test_allows_normal_text():
    assert inspect_text("monthly transaction report") == []
