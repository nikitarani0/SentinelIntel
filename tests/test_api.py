from fastapi.testclient import TestClient
from sentinelintel.api import app
def test_health():
 c=TestClient(app); r=c.get("/health")
 assert r.status_code==200 and r.json()["status"]=="ok"
def test_limit():
 c=TestClient(app); assert c.get("/indicators?limit=5000").status_code==400
