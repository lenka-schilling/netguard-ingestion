from src.alerts.service import AlertService
from src.config import AlertConfig, SeverityBands
from src.messages import DetectionType, Method, RawDetection, Severity

def _cfg(cooldown_s=60.0) -> AlertConfig:
    return AlertConfig(
        cooldown_s=cooldown_s,
        severity=SeverityBands(medium=2.0, high=5.0, critical=10.0)
    )

def _raw(method=Method.RULE, dtype=DetectionType.PORT_SCAN, key="10.0.0.5", dst="10.0.0.20", end=1010.0, ratio=3.0, flow_ids=None, context=None):
    if context is None and method == Method.ZSCORE:
        context = {"feature": "unique_dst_ports", "mean": 2.0, "std": 1.0, "z_score": 18.0}
    return RawDetection(
        method=method,
        type=dtype,
        key_type="src_ip",
        key=key,
        destination=dst,
        window_size_s=10,
        window_start=end - 10.0,
        window_end=end,
        observed={"unique_dst_ports": 30.0},
        threshold={"unique_dst_ports": 10.0},
        ratio=ratio,
        context=context or {},
        flow_ids=flow_ids or [],
    )

def test_alert_service_merges_rule_and_zscore_within_cooldown():
    svc = AlertService(_cfg(cooldown_s=60.0))

    r_rule = _raw(method=Method.RULE, end=1010.0, ratio=3.0, flow_ids=["f1", "f2"])
    r_ml = _raw(method=Method.ZSCORE, end=1020.0, ratio=6.0, flow_ids=["f2", "f3"])

    alerts = svc.process([r_rule, r_ml])
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.method == "rule+zscore"
    assert alert.severity == Severity.HIGH
    assert alert.window_end == 1020.0
    assert alert.flow_ids == ["f1", "f2", "f3"]

def test_alert_service_creates_new_alert_after_cooldown():
    svc = AlertService(_cfg(cooldown_s=30.0))

    svc.process([_raw(end=1010.0)])
    svc.process([_raw(end=1050.0)])

    assert len(svc.detections) == 2

def test_brute_force_separates_alerts_by_destination():
    svc = AlertService(_cfg(cooldown_s=60.0))

    svc.process([
        _raw(dtype=DetectionType.BRUTE_FORCE, dst="10.0.0.20", end=1010.0),
        _raw(dtype=DetectionType.BRUTE_FORCE, dst="10.0.0.21", end=1010.0),
    ])

    assert len(svc.detections) == 2

def test_alert_service_without_history_does_not_retain_detections():
    svc = AlertService(_cfg(), keep_history=False)
    returned = svc.process([_raw(end=1010.0)])

    assert len(returned) == 1
    assert svc.detections == []