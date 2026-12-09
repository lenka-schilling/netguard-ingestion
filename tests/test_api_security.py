import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from src import api, database
from src.messages import DetectionResults
from src.models import Flow


@pytest.fixture(autouse=True)
def isolated_api_env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'api_sec.db'}")
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(autocommit=False, autoflush=False, bind=engine))
    monkeypatch.setattr(api, "rate_limiter", api.RateLimiter(max_requests_per_minute=1000))
    for var in ("NETGUARD_USER_KEY", "NETGUARD_ADMIN_KEY", "NETGUARD_REQUIRE_USER_AUTH"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def client():
    return TestClient(api.app)


def _seed_alert_with_flow():
    flow = Flow(
        flow_id="flow_001",
        start_timestamp=1000.0,
        end_timestamp=1001.0,
        src_ip="10.0.0.5",
        dst_ip="10.0.0.20",
        src_port=50000,
        dst_port=80,
        protocol="TCP",
        packet_count=4,
        byte_count=240,
    ).to_dict()
    alert = DetectionResults(
        detection_id="deadbeef1234",
        timestamp="2026-11-10T10:00:00+00:00",
        type="PORT_SCAN",
        severity="HIGH",
        confidence=0.9,
        source="10.0.0.5",
        destination="10.0.0.20",
        time_window_s=10,
        window_start=1000.0,
        window_end=1010.0,
        method="rule",
        feature_values={"unique_dst_ports": 50.0},
        explanation="test",
        flow_ids=["flow_001"],
    )
    database.save_flows([flow])
    database.save_alerts([alert])


def test_user_endpoints_open_when_auth_disabled(client):
    assert client.get("/alerts").status_code == 200
    assert client.get("/traffic/current").status_code == 200


def test_user_auth_blocks_missing_and_invalid_key(client, monkeypatch):
    monkeypatch.setenv("NETGUARD_USER_KEY", "user-secret")
    monkeypatch.setenv("NETGUARD_ADMIN_KEY", "admin-secret")
    _seed_alert_with_flow()

    assert client.get("/alerts").status_code == 401
    assert client.get("/alerts", headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.get("/alerts/deadbeef1234/flows").status_code == 401

    assert client.get("/alerts", headers={"X-API-Key": "user-secret"}).status_code == 200
    assert client.get("/alerts/deadbeef1234/flows", headers={"X-API-Key": "user-secret"}).status_code == 200
    assert client.get("/alerts", headers={"X-API-Key": "admin-secret"}).status_code == 200


def test_user_auth_required_without_keys_returns_503(client, monkeypatch):
    monkeypatch.setenv("NETGUARD_REQUIRE_USER_AUTH", "true")
    assert client.get("/alerts").status_code == 503


def test_admin_endpoint_rbac(client, monkeypatch):
    # brak skonfigurowanego NETGUARD_ADMIN_KEY -> 503
    assert client.get("/admin/status").status_code == 503

    monkeypatch.setenv("NETGUARD_USER_KEY", "user-secret")
    monkeypatch.setenv("NETGUARD_ADMIN_KEY", "admin-secret")

    # brak klucza -> 401
    assert client.get("/admin/status").status_code == 401
    # klucz zwykłego użytkownika -> 403
    assert client.get("/admin/status", headers={"X-API-Key": "user-secret"}).status_code == 403
    # poprawny klucz admina (X-Admin-Key lub X-API-Key) -> 200
    res_admin = client.get("/admin/status", headers={"X-Admin-Key": "admin-secret"})
    assert res_admin.status_code == 200
    assert res_admin.json()["role"] == "admin"
    assert client.get("/admin/status", headers={"X-API-Key": "admin-secret"}).status_code == 200


@pytest.mark.parametrize("url", [
    "/alerts?severity=SUPER_HIGH",
    "/alerts?type=UNKNOWN_ATTACK",
    "/alerts?source=not-an-ip",
    "/alerts?destination=999.999.999.999",
    "/alerts?limit=0",
    "/alerts?limit=5000",
    "/alerts?start=2026-11-12T10:00:00Z&end=2026-11-10T10:00:00Z",
    "/alerts/short",
    "/alerts/invalid$chars!",
    "/alerts/deadbeef1234/flows?limit=9999",
])
def test_input_validation_rejects_bad_parameters(client, url):
    assert client.get(url).status_code == 422


def test_rate_limiting_returns_429_and_skips_dashboard(client, monkeypatch):
    monkeypatch.setattr(api, "rate_limiter", api.RateLimiter(max_requests_per_minute=2))

    assert client.get("/alerts").status_code == 200
    assert client.get("/alerts").status_code == 200
    blocked = client.get("/alerts")
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers

    # strona statyczna dashboardu nie jest blokowana
    assert client.get("/dashboard").status_code == 200