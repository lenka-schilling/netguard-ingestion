import pytest
import time
from src.models import Flow
from src import persister

class FakeBroker:
    def __init__(self, batches, empty_delay_s: float = 0.0, pending_batches=None):
        self._batches = list(batches)
        self._pending = list(pending_batches or [])
        self._empty_delay_s = empty_delay_s
        self.acked = []

    def consume_models(self, stream, model_cls, group, consumer, count, block_ms=500, pending=False):
        if pending:
            return self._pending.pop(0) if self._pending else []
        if self._batches:
            batch = self._batches.pop(0)
            if not batch and self._empty_delay_s > 0:
                time.sleep(self._empty_delay_s)
            return batch
        raise StopIteration

    def ack(self, stream, group, msg_id):
        self.acked.append((stream, group, msg_id))

def _mk_flow(fid: str) -> Flow:
    return Flow(
        flow_id=fid,
        start_timestamp=1000.0,
        end_timestamp=1001.0,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=12345,
        dst_port=80,
        protocol="TCP",
        packet_count=2,
        byte_count=120,
    )

def test_persister_flushes_and_acks_when_batch_size_reached(monkeypatch):
    saved_batches = []
    monkeypatch.setattr(persister, "save_flows", lambda flows: saved_batches.append(list(flows)))

    broker = FakeBroker([
        [("1-0", _mk_flow("f1")), ("2-0", _mk_flow("f2"))]
    ])

    with pytest.raises(StopIteration):
        persister.run_flow_persister(broker=broker, batch_size=2, flush_interval_s=60.0)

    assert len(saved_batches) == 1
    assert [f["flow_id"] for f in saved_batches[0]] == ["f1", "f2"]
    assert [mid for _, _, mid in broker.acked] == ["1-0", "2-0"]


def test_persister_flushes_partial_batch_after_interval(monkeypatch):
    saved_batches = []
    monkeypatch.setattr(persister, "save_flows", lambda flows: saved_batches.append(list(flows)))

    broker = FakeBroker([
        [("10-0", _mk_flow("f10"))],
        [],
    ], empty_delay_s=0.06,)

    with pytest.raises(StopIteration):
        persister.run_flow_persister(broker=broker, batch_size=500, flush_interval_s=0.05)

    assert len(saved_batches) == 1
    assert saved_batches[0][0]["flow_id"] == "f10"
    assert broker.acked[0][2] == "10-0"


def test_persister_recovers_pending_leftovers_on_startup(monkeypatch):
    saved_batches = []
    monkeypatch.setattr(persister, "save_flows", lambda flows: saved_batches.append(list(flows)))

    broker = FakeBroker(
        batches=[],
        pending_batches=[[("0-1", _mk_flow("f_old"))]],
    )

    with pytest.raises(StopIteration):
        persister.run_flow_persister(broker=broker, batch_size=500)

    assert len(saved_batches) == 1
    assert saved_batches[0][0]["flow_id"] == "f_old"
    assert [mid for _, _, mid in broker.acked] == ["0-1"]
