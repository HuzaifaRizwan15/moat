from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)
BLOCK = {"ip": "172.16.0.1", "reason": "Repeated attacks"}


def test_model_status():
    assert client.get("/model/status").status_code == 200


def test_block_preview():
    assert client.post("/blocklist", json=BLOCK).json()["applied"] is False


def test_block_needs_key():
    response = client.post("/blocklist", json={**BLOCK, "confirm": True})
    assert response.status_code == 401


def test_bad_ip():
    response = client.post("/blocklist", json={**BLOCK, "ip": "hello"})
    assert response.status_code == 422
