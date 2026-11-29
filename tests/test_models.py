import pytest
from pydantic import ValidationError
from src.models import Flow
from src.messages import DetectionType, Severity, Method, RawDetection, DetectionResults

def test_flow_model_to_dict_and_duration():
    flow = Flow(
        src_ip="192.168.1.10",
        dst_ip="10.0.0.1",
        src_port=54321,
        dst_port=80,
        protocol="TCP",
        start_timestamp=1000.0,
        end_timestamp=1002.5,
    )
    flow.packet_count = 3
    flow.byte_count = 450

    result = flow.to_dict()
    assert result["duration"] == 2.5
    assert result["packet_count"] == 3
    assert result["byte_count"] == 450
    assert "flow_id" in result
    assert "ingested_at" in result

def test_raw_detection_deterministic_id():
    kwargs = dict(
        method=Method.RULE,
        type=DetectionType.PORT_SCAN,
        key_type="src_ip",
        key="192.168.1.50",
        destination="10.0.0.5",
        window_size_s=10,
        window_start=1700000000.0,
        window_end=1700000010.0,
        observed={"unique_ports": 25.0},
        threshold={"unique_ports": 15.0},
        ratio=1.67,
    )
    det1 = RawDetection(**kwargs)
    det2 = RawDetection(**kwargs)

    assert det1.detection_id == det2.detection_id
    assert len(det1.detection_id) == 40

def test_detection_results_confidence_bounds():
    with pytest.raises(ValidationError):
        DetectionResults(
            detection_id="abc123",
            type=DetectionType.DOS_LIKE,
            severity=Severity.HIGH,
            confidence=1.5,
            time_window_s=10,
            window_start=1000.0,
            window_end=1010.0,
            method="rule",
            feature_values={"packet_rate": 5000.0},
            explanation="High packet rate detected",
        )