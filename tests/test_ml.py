from src.config import MLConfig
from src.detection.ml import ZScoreDetector
from src.messages import DetectionType, Method, WindowFeatures

def _wf(end_ts: float, conns: float, key="10.0.0.5", key_type="src_ip", w=10):
    return WindowFeatures(
        key_type=key_type,
        key=key,
        window_size_s=w,
        window_start=end_ts - w,
        window_end=end_ts,
        features={"connections": conns},
    )

def test_zscore_warmup_detection_and_no_baseline_poisoning():
    cfg = MLConfig(windows=[10], z_score_threshold=3.0, alpha=0.2, min_samples=3, min_sigma=1.0, ttl_s=300.0)
    det = ZScoreDetector(cfg)

    for i in range(1, 4):
        assert det.evaluate(_wf(end_ts=1000.0 + i * 10, conns=10.0)) == []

    hits = det.evaluate(_wf(end_ts=1040.0, conns=100.0))
    assert len(hits) == 1
    assert hits[0].method == Method.ZSCORE
    assert hits[0].type == DetectionType.ABNORMAL_CONN_PATTERN
    assert det.evaluate(_wf(end_ts=1050.0, conns=10.0)) == []

def test_zscore_cleans_up_stale_keys_after_ttl():
    cfg = MLConfig(windows=[10], z_score_threshold=3.0, alpha=0.2, min_samples=3, min_sigma=1.0, ttl_s=30.0)
    det = ZScoreDetector(cfg)

    det.evaluate(_wf(end_ts=1000.0, conns=5.0, key="10.0.0.1"))
    assert len(det._state) == 1

    det.evaluate(_wf(end_ts=1100.0, conns=5.0, key="10.0.0.2"))
    assert ("src_ip", "10.0.0.1", 10, "connections") not in det._state