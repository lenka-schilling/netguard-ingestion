from src.config import AbnormalRule, AlertConfig, BruteForceRule, Config, DetectionConfig, DosLikeRule, MLConfig, PortScanRule, RuleThresholds, SeverityBands, WindowsConfig
from src.detection.engine import DetectionEngine
from src.messages import Method, WindowFeatures

def _cfg() -> Config:
    return Config(
        windows=WindowsConfig(sizes_s=[10], lateness_s=1, dedup_ttl_s=60),
        detection=DetectionConfig(
            rules=RuleThresholds(
                port_scan=PortScanRule(unique_dst_ports={10: 20.0}, min_ports_per_host=2.0, ignore_broadcast=True),
                dos_like=DosLikeRule(connections={10: 100.0}),
                brute_force=BruteForceRule(attempts={10: 10.0}, ports=[22]),
                abnormal=AbnormalRule(windows=[10], multiplier=2.0, baseline={"connections": {10: 10.0}}, min_values={"connections": 5.0}, groups={}),
            ),
            ml=MLConfig(windows=[10], z_score_threshold=3.0, alpha=0.2, min_samples=2, min_sigma=1.0, ttl_s=300),
        ),
        alerts=AlertConfig(cooldown_s=60, severity=SeverityBands(medium=2.0, high=5.0, critical=10.0)),
    )

def test_engine_combines_rule_and_zscore_detections():
    engine = DetectionEngine(_cfg())

    for ts in (1010.0, 1020.0):
        engine.process(WindowFeatures(
            key_type="src_ip", key="10.0.0.5", window_size_s=10, window_start=ts - 10,
            window_end=ts, features={"unique_dst_ports": 2.0, "unique_dst_addrs": 1.0},
        ))

    res = engine.process(WindowFeatures(
        key_type="src_ip", key="10.0.0.5", window_size_s=10, window_start=1020.0, window_end=1030.0,
        features={"unique_dst_ports": 25.0, "unique_dst_addrs": 1.0},
        targets=[{"dst_ip": "10.0.0.20", "unique_dst_ports": 25, "top_port": 80, "top_port_connections": 1}],
    ))

    methods = {r.method for r in res}
    assert Method.RULE in methods
    assert Method.ZSCORE in methods