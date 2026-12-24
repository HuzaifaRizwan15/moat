from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)


def first_alert():
    return client.get("/alerts", params={"limit": 1}).json()[0]


def test_flow_details():
    flow_id = first_alert()["flow"]["id"]
    body = client.get(f"/flows/{flow_id}").json()
    assert body["features"]
    assert "true_label" not in body


def test_host_history():
    ip = first_alert()["flow"]["source_ip"]
    body = client.get(f"/hosts/{ip}/history").json()
    assert body["total_flows"] > 0
    assert body["alert_counts"]


def test_missing_alert():
    assert client.get("/alerts/999999").status_code == 404
