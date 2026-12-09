"""Ewaluacja jakości detekcji i wydajności pipeline'u NetGuard.

Uruchamia symulator ruchu z zapisanym ground truth, przepuszcza flowy przez
pipeline detekcji i liczy metryki: Precision, Recall, F1, FPR, FNR,
przepustowość (flows/s) oraz latencję detekcji (p50/p90/p95/p99/max ms).

Przykład użycia:
    python -m src.evaluation --scenario all --rate 50 --seed 42
    python -m src.evaluation --scenario all --method zscore --rate 50 --seed 42
    python -m src.evaluation --normal-only --rate 50 --duration 120 --seed 42
"""
import argparse
import json
import math
import os
import time
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from src.config import Config, load_config
from src.messages import DetectionType
from src.pipeline import run_flows
from src.simulator.scenarios import SCENARIOS
from src.simulator.simulator import TrafficSimulator

SCENARIO_TO_TYPE = {
    "port_scan": DetectionType.PORT_SCAN.value,
    "dos": DetectionType.DOS_LIKE.value,
    "brute_force": DetectionType.BRUTE_FORCE.value,
    "abnormal_pattern": DetectionType.ABNORMAL_CONN_PATTERN.value,
}


def _to_dict(alert: Any) -> dict:
    if isinstance(alert, dict):
        return alert
    if hasattr(alert, "model_dump"):
        return alert.model_dump()
    return dict(alert)


def _safe_div(num: float, den: float) -> Optional[float]:
    if den == 0:
        return None
    return round(num / den, 4)


def _percentile(values: list[float], p: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    idx = (len(ordered) - 1) * p
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(ordered[lo], 2)
    val = ordered[lo] + (ordered[hi] - ordered[lo]) * (idx - lo)
    return round(val, 2)


def _overlaps(start_a: float, end_a: float, start_b: float, end_b: float, tol: float = 0.0) -> bool:
    if tol > 0:
        return end_a >= start_b - tol and start_a <= end_b + tol
    if start_a == end_a:
        return start_b <= start_a < end_b
    if start_b == end_b:
        return start_a <= start_b < end_a
    return end_a > start_b and start_a < end_b


def alert_matches_episode(alert: dict, episode: dict, tolerance_s: float = 1.0) -> bool:
    """Sprawdza, czy alert odpowiada konkretnemu epizodowi z ground truth."""
    expected_type = SCENARIO_TO_TYPE.get(episode.get("scenario", ""))
    if not expected_type or alert.get("type") != expected_type:
        return False

    if not _overlaps(
        float(alert["window_start"]),
        float(alert["window_end"]),
        float(episode["start"]),
        float(episode["end"]),
        tol=tolerance_s,
    ):
        return False

    src = alert.get("source")
    dst = alert.get("destination")
    if src is None and dst is None:
        return False

    src_ips = set(episode.get("src_ips") or [])
    dst_ips = set(episode.get("dst_ips") or [])
    if src is not None and src_ips and src not in src_ips:
        return False
    if dst is not None and dst_ips and dst not in dst_ips:
        return False
    return True


def _normal_windows(start_time: float, end_time: float, episodes: list[dict], window_s: float) -> list[tuple[float, float]]:
    """Dzieli zakres symulacji na okna o długości window_s i zwraca te, które nie pokrywają się z żadnym atakiem."""
    if window_s <= 0 or end_time <= start_time:
        return []
    windows = []
    t = start_time
    while t < end_time:
        w_end = min(t + window_s, end_time)
        if not any(_overlaps(t, w_end, float(ep["start"]), float(ep["end"])) for ep in episodes):
            windows.append((t, w_end))
        t += window_s
    return windows


def _matches_method(alert: dict, method: str) -> bool:
    if method == "all":
        return True
    methods = str(alert.get("method") or "").split("+")
    return method in methods


def evaluate_detections(
    alerts: Iterable[Any],
    ground_truth: dict,
    window_s: float = 10.0,
    tolerance_s: float = 1.0,
    method: str = "all",
) -> dict:
    """Liczy metryki detekcji (Precision, Recall, F1, FPR, FNR) oraz rozbicie per scenariusz."""
    alert_dicts = [a for a in (_to_dict(item) for item in alerts) if _matches_method(a, method)]
    episodes = list(ground_truth.get("episodes") or [])

    matched_episode_ids: set[str] = set()
    episode_matches: dict[str, list[dict]] = {ep["episode_id"]: [] for ep in episodes}
    tp_alerts: list[dict] = []
    fp_alerts: list[dict] = []

    for alert in alert_dicts:
        matched = False
        for ep in episodes:
            if alert_matches_episode(alert, ep, tolerance_s=tolerance_s):
                matched = True
                matched_episode_ids.add(ep["episode_id"])
                episode_matches[ep["episode_id"]].append(alert)
        if matched:
            tp_alerts.append(alert)
        else:
            fp_alerts.append(alert)

    tp_episodes = len(matched_episode_ids)
    fn_episodes = len(episodes) - tp_episodes
    tp_alert_count = len(tp_alerts)
    fp_alert_count = len(fp_alerts)

    norm_wins = _normal_windows(
        float(ground_truth["start_time"]),
        float(ground_truth["end_time"]),
        episodes,
        window_s=window_s,
    )
    fp_windows = sum(
        1
        for w_start, w_end in norm_wins
        if any(_overlaps(float(a["window_start"]), float(a["window_end"]), w_start, w_end) for a in fp_alerts)
    )
    tn_windows = max(0, len(norm_wins) - fp_windows)

    precision = _safe_div(tp_alert_count, tp_alert_count + fp_alert_count)
    recall = _safe_div(tp_episodes, tp_episodes + fn_episodes)
    fnr = _safe_div(fn_episodes, tp_episodes + fn_episodes)
    fpr = _safe_div(fp_alert_count, fp_alert_count + tn_windows)
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if precision is not None and recall is not None and (precision + recall) > 0
        else (0.0 if precision is not None and recall is not None else None)
    )

    per_scenario: dict[str, dict] = {}
    for scenario_name, expected_type in SCENARIO_TO_TYPE.items():
        sc_eps = [ep for ep in episodes if ep.get("scenario") == scenario_name]
        if not sc_eps and not any(a.get("type") == expected_type for a in fp_alerts):
            continue
        sc_tp_ep = sum(1 for ep in sc_eps if ep["episode_id"] in matched_episode_ids)
        sc_fn_ep = len(sc_eps) - sc_tp_ep
        sc_tp_alerts = sum(1 for a in tp_alerts if a.get("type") == expected_type)
        sc_fp_alerts = sum(1 for a in fp_alerts if a.get("type") == expected_type)
        sc_prec = _safe_div(sc_tp_alerts, sc_tp_alerts + sc_fp_alerts)
        sc_rec = _safe_div(sc_tp_ep, sc_tp_ep + sc_fn_ep)
        sc_f1 = (
            round(2 * sc_prec * sc_rec / (sc_prec + sc_rec), 4)
            if sc_prec is not None and sc_rec is not None and (sc_prec + sc_rec) > 0
            else (0.0 if sc_prec is not None and sc_rec is not None else None)
        )
        per_scenario[scenario_name] = {
            "expected_type": expected_type,
            "episodes_total": len(sc_eps),
            "episodes_detected": sc_tp_ep,
            "episodes_missed": sc_fn_ep,
            "tp_alerts": sc_tp_alerts,
            "fp_alerts": sc_fp_alerts,
            "precision": sc_prec,
            "recall": sc_rec,
            "f1": sc_f1,
        }

    latencies = [float(a["latency_ms"]) for a in alert_dicts if a.get("latency_ms") is not None]
    latency_stats = {
        "count": len(latencies),
        "min_ms": round(min(latencies), 2) if latencies else None,
        "avg_ms": round(sum(latencies) / len(latencies), 2) if latencies else None,
        "p50_ms": _percentile(latencies, 0.50),
        "p90_ms": _percentile(latencies, 0.90),
        "p95_ms": _percentile(latencies, 0.95),
        "p99_ms": _percentile(latencies, 0.99),
        "max_ms": round(max(latencies), 2) if latencies else None,
    }

    return {
        "counts": {
            "episodes_total": len(episodes),
            "tp_episodes": tp_episodes,
            "fn_episodes": fn_episodes,
            "alerts_total": len(alert_dicts),
            "tp_alerts": tp_alert_count,
            "fp_alerts": fp_alert_count,
            "normal_windows_total": len(norm_wins),
            "tn_windows": tn_windows,
            "fp_windows": fp_windows,
        },
        "metrics": {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "fpr": fpr,
            "fnr": fnr,
        },
        "per_scenario": per_scenario,
        "latency": latency_stats,
        "episodes_detail": [
            {
                "episode_id": ep["episode_id"],
                "scenario": ep["scenario"],
                "detected": ep["episode_id"] in matched_episode_ids,
                "matched_alert_ids": [a["detection_id"] for a in episode_matches[ep["episode_id"]]],
            }
            for ep in episodes
        ],
        "false_positive_alerts": [
            {
                "detection_id": a.get("detection_id"),
                "type": a.get("type"),
                "source": a.get("source"),
                "destination": a.get("destination"),
                "window_start": a.get("window_start"),
                "window_end": a.get("window_end"),
                "method": a.get("method"),
            }
            for a in fp_alerts
        ],
    }


def run_evaluation(
    scenarios: list[str],
    rate: float = 50.0,
    duration: float = 60.0,
    anomaly_scale: float = 1.0,
    seed: Optional[int] = 42,
    window_s: float = 10.0,
    method: str = "all",
    config: Optional[Config] = None,
) -> dict:
    """Uruchamia pełną symulację + pipeline detekcji i zwraca raport ewaluacyjny."""
    cfg = config or load_config()
    sim = TrafficSimulator(
        scenarios=scenarios,
        rate=rate,
        duration=duration,
        anomaly_scale=anomaly_scale,
        seed=seed,
    )

    gen_start = time.perf_counter()
    flows = [sf.flow.to_dict() for sf in sim.flows()]
    gen_elapsed = time.perf_counter() - gen_start
    gt = sim.ground_truth()

    pipe_start = time.perf_counter()
    alerts = run_flows(flows, config=cfg)
    pipe_elapsed = time.perf_counter() - pipe_start

    evaluation = evaluate_detections(alerts, gt, window_s=window_s, method=method)
    evaluation["run"] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scenarios": scenarios,
        "method": method,
        "rate_flows_per_s": rate,
        "duration_s": sim.duration,
        "anomaly_scale": anomaly_scale,
        "seed": seed,
        "window_s": window_s,
    }
    evaluation["performance"] = {
        "total_flows": len(flows),
        "generation_time_s": round(gen_elapsed, 3),
        "pipeline_time_s": round(pipe_elapsed, 3),
        "throughput_flows_per_s": round(len(flows) / pipe_elapsed, 1) if pipe_elapsed > 0 else None,
    }
    return evaluation


def _fmt(value: Optional[float], pct: bool = False) -> str:
    if value is None:
        return "N/A"
    return f"{value * 100:.1f}%" if pct else f"{value:.4f}"


def print_report(report: dict) -> None:
    m = report["metrics"]
    c = report["counts"]
    p = report["performance"]
    lat = report["latency"]

    print("\n=== NetGuard Evaluation Report ===")
    print(
        f"Scenarios: {', '.join(report['run']['scenarios']) or 'normal-only'} | "
        f"Method: {report['run'].get('method', 'all')} | "
        f"Rate: {report['run']['rate_flows_per_s']} flows/s | Seed: {report['run']['seed']}"
    )
    print(
        f"Flows: {p['total_flows']} | Pipeline time: {p['pipeline_time_s']}s | "
        f"Throughput: {p['throughput_flows_per_s']} flows/s"
    )
    print("\n--- Detection Quality ---")
    print(
        f"Episodes: {c['tp_episodes']}/{c['episodes_total']} detected (FN={c['fn_episodes']}) | "
        f"Alerts: {c['alerts_total']} (TP={c['tp_alerts']}, FP={c['fp_alerts']}) | "
        f"Normal windows: TN={c['tn_windows']}/{c['normal_windows_total']}"
    )
    print(
        f"Precision: {_fmt(m['precision'], pct=True)} | "
        f"Recall: {_fmt(m['recall'], pct=True)} | "
        f"F1: {_fmt(m['f1'], pct=True)} | "
        f"FPR: {_fmt(m['fpr'], pct=True)} | "
        f"FNR: {_fmt(m['fnr'], pct=True)}"
    )

    if report["per_scenario"]:
        print("\n--- Per Scenario ---")
        for name, stats in report["per_scenario"].items():
            print(
                f"  {name:18s} -> detected={stats['episodes_detected']}/{stats['episodes_total']} "
                f"TP_alerts={stats['tp_alerts']} FP_alerts={stats['fp_alerts']} "
                f"P={_fmt(stats['precision'], pct=True)} R={_fmt(stats['recall'], pct=True)} F1={_fmt(stats['f1'], pct=True)}"
            )

    if lat["count"] > 0:
        print(
            f"\n--- Latency (n={lat['count']}) ---\n"
            f"min={lat['min_ms']} ms | avg={lat['avg_ms']} ms | "
            f"p50={lat['p50_ms']} ms | p90={lat['p90_ms']} ms | "
            f"p95={lat['p95_ms']} ms | p99={lat['p99_ms']} ms | max={lat['max_ms']} ms"
        )
    print()


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate NetGuard detection metrics on simulated traffic.")
    parser.add_argument(
        "--scenario",
        action="append",
        default=[],
        choices=list(SCENARIOS) + ["all"],
        help="Scenarios to run (default: all, unless --normal-only is set).",
    )
    parser.add_argument("--normal-only", action="store_true", help="Run only normal traffic (to measure FPR).")
    parser.add_argument(
        "--method",
        default="all",
        choices=["all", "rule", "zscore"],
        help="Filter evaluated detections by detection method (default: all).",
    )
    parser.add_argument("--rate", type=float, default=50.0, help="Normal traffic rate in flows/s (default: 50).")
    parser.add_argument("--duration", type=float, default=60.0, help="Base simulated duration in s (default: 60).")
    parser.add_argument("--anomaly-scale", type=float, default=1.0, help="Scenario rate multiplier (default: 1.0).")
    parser.add_argument("--seed", type=int, default=42, help="Random seed (default: 42).")
    parser.add_argument("--window-s", type=float, default=10.0, help="Normal-window bucket size in s (default: 10).")
    parser.add_argument(
        "--output",
        default="output/evaluation_report.json",
        help="Path to write JSON evaluation report.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> None:
    args = parse_args(argv)
    if args.normal_only:
        scenarios: list[str] = []
    elif not args.scenario or "all" in args.scenario:
        scenarios = list(SCENARIOS)
    else:
        scenarios = list(dict.fromkeys(args.scenario))

    report = run_evaluation(
        scenarios=scenarios,
        rate=args.rate,
        duration=args.duration,
        anomaly_scale=args.anomaly_scale,
        seed=args.seed,
        window_s=args.window_s,
        method=args.method,
    )
    print_report(report)

    if args.output:
        parent = os.path.dirname(args.output)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"Report saved to {args.output}")


if __name__ == "__main__":
    main()