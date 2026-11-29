import pytest
from src.alerts.classification import confidence_from_ratio, explain, severity_from_ratio
from src.config import SeverityBands
from src.messages import DetectionType, Method, RawDetection, Severity

def _raw(method=Method.RULE, dtype=DetectionType.PORT_SCAN, observed=None, threshold=None, context=None, destination="10.0.0.20"):
    obs = observed or {"unique_dst_ports": 50.0}
    thr = threshold or {"unique_dst_ports": 20.0}
    feat = next(iter(obs))
    return RawDetection(
        method=method,
        type=dtype,
        key_type="src_ip",
        key="10.0.0.5",
        destination=destination,
        window_size_s=10,
        window_start=1000.0,
        window_end=1010.0,
        observed=obs,
        threshold=thr,
        ratio=obs[feat] / thr[feat],
        context=context or {},
    )

def test_severity_from_ratio_bands():
    bands = SeverityBands(medium=2.0, high=5.0, critical=10.0)
    assert severity_from_ratio(1.5, bands) == Severity.LOW
    assert severity_from_ratio(2.0, bands) == Severity.MEDIUM
    assert severity_from_ratio(5.0, bands) == Severity.HIGH
    assert severity_from_ratio(10.0, bands) == Severity.CRITICAL

def test_confidence_from_ratio_and_method_bonus():
    assert confidence_from_ratio(1.0, both_methods=False) == 0.5
    assert confidence_from_ratio(1.0, both_methods=True) == 0.6
    assert confidence_from_ratio(2.0, both_methods=False) == 0.75
    assert confidence_from_ratio(1000.0, both_methods=False) == 1.0

@pytest.mark.parametrize("raw, expected_fragment", [
    (_raw(dtype=DetectionType.PORT_SCAN), "50 distinct destination ports on 10.0.0.20"),
    (_raw(dtype=DetectionType.BRUTE_FORCE, observed={"attempts": 30.0}, threshold={"attempts": 10.0}, context={"port": 22}), "10.0.0.20:22"),
    (_raw(dtype=DetectionType.DOS_LIKE, observed={"connections": 500.0}, threshold={"connections": 100.0}, context={"unique_src_addrs": 12}), "from 12 distinct sources"),
    (_raw(method=Method.ZSCORE, observed={"connections": 100.0}, threshold={"connections": 3.0}, context={"feature": "connections", "mean": 10.0, "std": 2.0, "z_score": 45.0}), "z = 45.0"),
])
def test_explain_generates_readable_message(raw, expected_fragment):
    assert expected_fragment in explain(raw)