"""Pełny obieg bez brokera i bazy: flowy -> okna -> detekcje -> alarmy.
Osobno od main.py (które czyta PCAP), żeby dało się to testować na gotowych flowach."""
import logging
import time
from typing import Callable, Iterable, Optional

from src.alerts.service import AlertService
from src.broker import DEFAULT_GROUP, FLOWS_STREAM, RedisStreamBroker
from src.config import Config, load_config
from src.detection.engine import DetectionEngine
from src.messages import DetectionResults, WindowFeatures
from src.stream_processor.windows import WindowProcessor
from src.models import Flow

logger = logging.getLogger("NetGuard.Pipeline")


def _event_time(flow):
    if hasattr(flow, "flow"):
        flow = flow.flow
    if isinstance(flow, dict):
        return flow.get("end_timestamp", flow["start_timestamp"])
    return getattr(flow, "end_timestamp", None) or flow.start_timestamp

def _build_windows_from_flows(flows: Iterable, cfg: Config) -> tuple[list[WindowFeatures], int, int]:
    processors = [WindowProcessor.from_config(k, cfg.windows) for k in ("src_ip", "dst_ip")]
    windows_out: list[WindowFeatures] = []
    n_flows = 0

    for flow in sorted(flows, key=_event_time):
        n_flows += 1
        for p in processors:
            windows_out.extend(p.add(flow))
    for p in processors:
        windows_out.extend(p.flush())

    late_dropped = processors[0].late if processors else 0
    return windows_out, n_flows, late_dropped


def run_flows(flows: Iterable, config: Optional[Config] = None) -> list[DetectionResults]:
    cfg = config or load_config()
    windows, n_flows, late_dropped = _build_windows_from_flows(flows, cfg)
    engine = DetectionEngine(cfg)
    service = AlertService(cfg.alerts)

    n_raw = 0
    for w in windows:
        raws = engine.process(w)
        n_raw += len(raws)
        service.process(raws)

    result = service.detections
    logger.info(
        "pipeline done: flows=%d windows=%d raw_detections=%d alerts=%d late_dropped=%d",
        n_flows,
        len(windows),
        n_raw,
        len(result),
        late_dropped,
    )
    return result

def run_detection_worker(
    broker: Optional[RedisStreamBroker] = None,
    config: Optional[Config] = None,
    flows_stream: str = FLOWS_STREAM,
    group: str = DEFAULT_GROUP,
    consumer_name: str = "worker-1",
    max_empty_polls: Optional[int] = None,
    block_ms: int = 500,
    on_alerts: Optional[Callable[[list[DetectionResults]], None]] = None,
    idle_flush_s: float = 3.0,
    claim_idle_ms: int = 30_000,
    claim_every_s: float = 10.0,
    roles: tuple = ("src_ip", "dst_ip"),
    replay_horizon_s: Optional[float] = None,
) -> list[DetectionResults]:
    """Konsumuje Flow z brokera, uruchamia detekcję, publikuje DetectionResults i wywołuje on_alerts."""
    cfg = config or load_config()
    b = broker or RedisStreamBroker()
    processors = [WindowProcessor.from_config(k, cfg.windows) for k in roles]
    engine = DetectionEngine(cfg)
    service = AlertService(cfg.alerts, keep_history=on_alerts is None)

    def handle(items) -> None:
        windows: list[WindowFeatures] = []
        for _, flow_obj in items:
            flow_dict = flow_obj.to_dict()
            for p in processors:
                windows.extend(p.add(flow_dict))
        _process_windows(windows, engine, service, on_alerts)
        for msg_id, _ in items:
            b.ack(flows_stream, group, msg_id)

    def read(pending: bool):
        return list(
            b.consume_models(
                stream=flows_stream,
                model_cls=Flow,
                group=group,
                consumer=consumer_name, 
                count=64,
                block_ms=block_ms,
                pending=pending,
            )
        )

    if replay_horizon_s:
        upper = b.replay_upper_bound(flows_stream, group)
        if upper is None:
            history = []
        else:
            pend = b.client.xpending(flows_stream, group)
            history = b.replay_recent(flows_stream, Flow, replay_horizon_s, before_id=upper, inclusive=not (pend and pend.get("pending")))
        for flow_obj in history:
            d = flow_obj.to_dict()
            for p in processors:
                for w in p.add(d):
                    service.process(engine.process(w))
        logger.info("Replayed %d recent flow(s) from '%s' to rebuild windows", len(history), flows_stream)

    while True:
        items = read(pending=True)
        if not items:
            break
        handle(items)

    empty_polls = 0
    last_data = time.monotonic()
    last_claim = last_data
    flushed_since_data = True
    while True:
        now = time.monotonic()
        if now - last_claim >= claim_every_s:
            last_claim = now
            stale = list(
                b.claim_stale(
                    flows_stream, Flow, group=group, consumer=consumer_name,
                    min_idle_ms=claim_idle_ms, count=64,
                )
            )
            if stale:
                handle(stale)

        items = read(pending=False)
        if items:
            empty_polls = 0
            last_data = time.monotonic()
            flushed_since_data = False
            handle(items)
            continue

        empty_polls += 1
        done = max_empty_polls is not None and empty_polls >= max_empty_polls
        silent = time.monotonic() - last_data >= idle_flush_s
        if not flushed_since_data and (silent or done):
            flushed: list[WindowFeatures] = []
            for p in processors:
                flushed.extend(p.flush())
            _process_windows(flushed, engine, service, on_alerts)
            flushed_since_data = True
        if done:
            break

    return service.detections

def _process_windows(
        windows: list[WindowFeatures],
        engine: DetectionEngine,
        service: AlertService,
        on_alerts: Optional[Callable[[list[DetectionResults]], None]],
) -> None:
    touched: dict[str, DetectionResults] = {}
    for w in windows:
        raws = engine.process(w)
        if raws:
            for alert in service.process(raws):
                touched[alert.detection_id] = alert
    if touched and on_alerts is not None:
        on_alerts(list(touched.values()))