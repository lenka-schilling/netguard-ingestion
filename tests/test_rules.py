from src.config import AbnormalRule, BruteForceRule, DosLikeRule, PortScanRule, RuleThresholds, AbnormalGroup
from src.detection.rules import RuleDetector
from src.messages import DetectionType, WindowFeatures

def _rules(**overrides) -> RuleThresholds:
    data = dict(
        port_scan=PortScanRule(unique_dst_ports={10: 20.0}, min_ports_per_host=2.0, ignore_broadcast=True),
        dos_like=DosLikeRule(connections={10: 100.0}, packets_per_s={10: 1000.0}),
        brute_force=BruteForceRule(attempts={10: 10.0}, ports=[22]),
        abnormal=AbnormalRule(windows=[10], multiplier=2.0, baseline={"connections": {10: 10.0}}, min_values={"connections": 5.0}, groups={},),
    )
    data.update(overrides)
    return RuleThresholds(**data)

def _wf(key="10.0.0.5", key_type="src_ip", w=10, features=None, targets=None):
    return WindowFeatures(
        key_type=key_type,
        key=key,
        window_size_s=w,
        window_start=1000.0,
        window_end=1000.0 + w,
        features=features or {},
        targets=targets or [],
    )

def test_port_scan_detection_and_broadcast_ignore():
    det = RuleDetector(_rules())

    w_scan = _wf(
        features={"unique_dst_ports": 25.0, "unique_dst_addrs": 1.0},
        targets=[{"dst_ip": "10.0.0.20", "unique_dst_ports": 25, "top_port": 80, "top_port_connections": 1}],
    )
    res = det.evaluate(w_scan)
    assert len(res) == 1
    assert res[0].type == DetectionType.PORT_SCAN
    assert res[0].destination == "10.0.0.20"

    w_bcast = _wf(
        features={"unique_dst_ports": 25.0, "unique_dst_addrs": 1.0},
        targets=[{"dst_ip": "10.0.0.255", "unique_dst_ports": 25, "top_port": 137, "top_port_connections": 1}],
    )
    assert det.evaluate(w_bcast) == []

def test_brute_force_detection_only_on_configured_ports():
    det = RuleDetector(_rules())

    w_ssh = _wf(targets=[{"dst_ip": "10.0.0.20", "top_port": 22, "top_port_connections": 15, "unique_dst_ports": 1}])
    res = det.evaluate(w_ssh)
    assert len(res) == 1
    assert res[0].type == DetectionType.BRUTE_FORCE
    assert res[0].context["port"] == 22

    w_other = _wf(targets=[{"dst_ip": "10.0.0.20", "top_port": 8080, "top_port_connections": 15, "unique_dst_ports": 1}])
    assert det.evaluate(w_other) == []

def test_dos_like_detection_on_dst_ip():
    det = RuleDetector(_rules())
    w_dos = _wf(
        key="10.0.0.20",
        key_type="dst_ip",
        w=10,
        features={"connections": 150.0, "packets_per_s": 50.0, "unique_src_addrs": 10.0},
    )
    res = det.evaluate(w_dos)
    assert len(res) == 1
    assert res[0].type == DetectionType.DOS_LIKE
    assert res[0].destination == "10.0.0.20"

def test_abnormal_respects_groups_enabled_and_multiplier():
    rules = _rules(
        abnormal=AbnormalRule(
            windows=[10],
            multiplier=2.0,
            baseline={"connections": {10: 10.0}},
            min_values={"connections": 5.0},
            groups={
                "ignored_backup": AbnormalGroup(hosts=["10.0.0.99"], enabled=False, multiplier=2.0),
                "high_dns": AbnormalGroup(hosts=["10.0.0.53"], enabled=True, multiplier=10.0),
            },
        )
    )
    det = RuleDetector(rules)

    assert det.evaluate(_wf(key="10.0.0.99", features={"connections": 9999.0})) == []
    assert len(det.evaluate(_wf(key="10.0.0.10", features={"connections": 50.0}))) == 1
    assert det.evaluate(_wf(key="10.0.0.53", features={"connections": 50.0})) == []