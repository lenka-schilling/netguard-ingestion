import json

from src.evaluation import evaluate_detections, main, run_evaluation
from src.messages import DetectionResults


def _alert(
    det_id: str,
    atype: str,
    w_start: float,
    w_end: float,
    source=None,
    destination=None,
    method="rule",
    latency_ms=12.0,
):
    return DetectionResults(
        detection_id=det_id,
        timestamp="2026-11-10T10:00:00+00:00",
        type=atype,
        severity="HIGH",
        confidence=0.9,
        source=source,
        destination=destination,
        time_window_s=10,
        window_start=w_start,
        window_end=w_end,
        method=method,
        feature_values={"x": 10.0},
        explanation="test",
        latency_ms=latency_ms,
    )


def _sample_ground_truth():
    return {
        "start_time": 0.0,
        "end_time": 100.0,
        "episodes": [
            {
                "episode_id": "port_scan-1",
                "scenario": "port_scan",
                "start": 20.0,
                "end": 30.0,
                "src_ips": ["198.51.100.23"],
                "dst_ips": ["10.10.0.10"],
            },
            {
                "episode_id": "dos-2",
                "scenario": "dos",
                "start": 60.0,
                "end": 70.0,
                "src_ips": ["198.51.100.100", "198.51.100.101"],
                "dst_ips": ["10.10.0.11"],
            },
        ],
    }


def test_perfect_detection_metrics():
    gt = _sample_ground_truth()
    alerts = [
        _alert("aaaa1111", "PORT_SCAN", 20.0, 30.0, source="198.51.100.23", destination="10.10.0.10", latency_ms=10.0),
        _alert("bbbb2222", "DOS_LIKE", 60.0, 70.0, source=None, destination="10.10.0.11", latency_ms=20.0),
    ]
    res = evaluate_detections(alerts, gt, window_s=10.0)
    assert res["metrics"] == {
        "precision": 1.0,
        "recall": 1.0,
        "f1": 1.0,
        "fpr": 0.0,
        "fnr": 0.0,
    }
    assert res["counts"]["tn_windows"] == 8
    assert res["latency"]["p50_ms"] == 15.0
    assert res["latency"]["max_ms"] == 20.0


def test_missed_episode_and_false_positive():
    gt = _sample_ground_truth()
    alerts = [
        _alert("aaaa1111", "PORT_SCAN", 20.0, 30.0, source="198.51.100.23", destination="10.10.0.10"),
        _alert("cccc3333", "PORT_SCAN", 40.0, 50.0, source="10.10.1.15", destination="10.10.0.10"),
        _alert("dddd4444", "BRUTE_FORCE", 60.0, 70.0, source="10.10.1.12", destination="10.10.0.11"),
    ]
    res = evaluate_detections(alerts, gt, window_s=10.0)
    assert res["counts"]["tp_episodes"] == 1
    assert res["counts"]["fn_episodes"] == 1
    assert res["counts"]["tp_alerts"] == 1
    assert res["counts"]["fp_alerts"] == 2
    assert res["counts"]["tn_windows"] == 7
    assert res["metrics"]["precision"] == round(1 / 3, 4)
    assert res["metrics"]["recall"] == 0.5
    assert res["metrics"]["fnr"] == 0.5
    assert res["metrics"]["fpr"] == round(2 / (2 + 7), 4)
    assert len(res["false_positive_alerts"]) == 2


def test_normal_only_measures_fpr():
    gt = {"start_time": 0.0, "end_time": 100.0, "episodes": []}
    alerts = [_alert("eeee5555", "ABNORMAL_CONN_PATTERN", 30.0, 40.0, source="10.10.1.10")]
    res = evaluate_detections(alerts, gt, window_s=10.0)
    assert res["metrics"]["recall"] is None
    assert res["metrics"]["fnr"] is None
    assert res["metrics"]["precision"] == 0.0
    assert res["metrics"]["fpr"] == 0.1


def test_latency_percentiles_and_method_filter():
    gt = _sample_ground_truth()
    alerts = [
        _alert("1111aaaa", "PORT_SCAN", 20.0, 30.0, source="198.51.100.23", method="rule", latency_ms=10.0),
        _alert("2222bbbb", "DOS_LIKE", 60.0, 70.0, destination="10.10.0.11", method="rule+zscore", latency_ms=20.0),
        _alert("3333cccc", "BRUTE_FORCE", 80.0, 90.0, source="10.10.1.12", method="zscore", latency_ms=30.0),
        _alert("4444dddd", "BRUTE_FORCE", 80.0, 90.0, source="10.10.1.13", method="zscore", latency_ms=40.0),
        _alert("5555eeee", "BRUTE_FORCE", 80.0, 90.0, source="10.10.1.14", method="zscore", latency_ms=50.0),
    ]
    all_res = evaluate_detections(alerts, gt, method="all")
    assert all_res["latency"]["p50_ms"] == 30.0
    assert all_res["latency"]["p90_ms"] == 46.0
    assert all_res["latency"]["p95_ms"] == 48.0
    assert all_res["latency"]["p99_ms"] == 49.6

    z_res = evaluate_detections(alerts, gt, method="zscore")
    assert z_res["counts"]["alerts_total"] == 4
    assert z_res["counts"]["tp_alerts"] == 1
    assert z_res["counts"]["fp_alerts"] == 3


def test_end_to_end_evaluation_detects_port_scan():
    report = run_evaluation(scenarios=["port_scan"], rate=10.0, duration=60.0, anomaly_scale=1.0, seed=42)
    assert report["performance"]["total_flows"] > 0
    assert report["performance"]["throughput_flows_per_s"] > 0
    assert report["counts"]["episodes_total"] == 1
    assert report["counts"]["tp_episodes"] == 1
    assert report["metrics"]["recall"] == 1.0


def test_cli_main_writes_report_and_prints_summary(tmp_path, capsys):
    out_file = tmp_path / "eval_out.json"
    main(["--scenario", "port_scan", "--rate", "10", "--duration", "30", "--seed", "42", "--output", str(out_file)])
    captured = capsys.readouterr().out
    assert "NetGuard Evaluation Report" in captured
    assert "p90=" in captured and "p99=" in captured
    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert saved["run"]["method"] == "all"
    assert saved["counts"]["tp_episodes"] == 1