import redis
from src.broker import RedisStreamBroker, flows_stream, shard_of
from src.models import Flow

class FakeRedisClient:
    def __init__(self, entries=None, group_error=None):
        self.entries = entries or []
        self.group_error = group_error
        self.acked = []
        self.added = []

    def xgroup_create(self, name, groupname, id, mkstream):
        if self.group_error:
            raise self.group_error

    def xadd(self, name, fields, maxlen=None, approximate=None):
        self.added.append((name, fields))
        return "1-0"

    def pipeline(self, transaction=False):
        return self

    def execute(self):
        return [f"{i}-0" for i in range(len(self.added))]

    def xreadgroup(self, groupname, consumername, streams, count, block=None):
        if not self.entries:
            return []
        batch, self.entries = self.entries, []
        return [("netguard.flows", batch)]

    def xack(self, stream, group, msg_id):
        self.acked.append((stream, group, msg_id))


def _mk_flow() -> Flow:
    return Flow(
        flow_id="f1",
        start_timestamp=1000.0,
        end_timestamp=1001.0,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=12345,
        dst_port=80,
        protocol="TCP",
    )

def test_ensure_group_ignores_busygroup():
    broker = RedisStreamBroker()
    broker._client = FakeRedisClient(group_error=redis.ResponseError("BUSYGROUP Consumer Group name already exists"))
    broker.ensure_group("netguard.flows", "workers")

def test_publish_batch_and_consume_skips_corrupted_messages():
    flow = _mk_flow()
    broker = RedisStreamBroker()
    fake = FakeRedisClient(entries=[
        ("1-0", {"payload": flow.model_dump_json()}),
        ("2-0", {"payload": "{corrupted_json}"}),
        ("3-0", {}),
    ])
    broker._client = fake

    assert broker.publish_batch("netguard.flows", [flow, flow]) == 2
    assert len(fake.added) == 2

    consumed = list(broker.consume_models("netguard.flows", Flow))
    assert len(consumed) == 1
    assert consumed[0][0] == "1-0"
    assert consumed[0][1].flow_id == "f1"
    assert [mid for _, _, mid in fake.acked] == ["2-0", "3-0"]

def test_consume_pending_and_claim_stale():
    flow = _mk_flow()
    broker = RedisStreamBroker()

    class FakeClientWithClaim(FakeRedisClient):
        def xautoclaim(self, name, groupname, consumername, min_idle_time, start_id, count):
            return ("0-0", [("9-0", {"payload": flow.model_dump_json()}), ("10-0", None)])

    fake = FakeClientWithClaim(entries=[("5-0", {"payload": flow.model_dump_json()})])
    broker._client = fake

    pending_items = list(broker.consume_models("netguard.flows", Flow, pending=True))
    assert [mid for mid, _ in pending_items] == ["5-0"]

    claimed = list(broker.claim_stale("netguard.flows", Flow))
    assert [mid for mid, _ in claimed] == ["9-0"]
    assert ("netguard.flows", "netguard-workers", "10-0") in fake.acked

def test_publish_sharded_routes_by_src_and_dst_ip():
    broker = RedisStreamBroker()
    fake = FakeRedisClient()
    broker._client = fake

    f1 = _mk_flow()
    assert broker.publish_sharded([f1], num_shards=2) == 1

    expected_src = flows_stream("src", shard_of("10.0.0.1", 2))
    expected_dst = flows_stream("dst", shard_of("10.0.0.2", 2))
    assert [stream for stream, _ in fake.added] == [expected_src, expected_dst]

def test_replay_upper_bound_and_replay_recent():
    broker = RedisStreamBroker()

    class FakeClientWithReplay(FakeRedisClient):
        def __init__(self):
            super().__init__()
            self.pending_info = {"pending": 1, "min": "3-0"}
            self.groups_info = [{"name": "netguard-workers", "last-delivered-id": "4-0"}]
            self.rev_entries = [
                ("3-0", {"payload": _mk_flow().model_copy(update={"flow_id": "f_pend", "end_timestamp": 103.0}).model_dump_json()}),
                ("2-0", {"payload": _mk_flow().model_copy(update={"flow_id": "f_new", "end_timestamp": 102.0}).model_dump_json()}),
                ("1-0", {"payload": _mk_flow().model_copy(update={"flow_id": "f_mid", "end_timestamp": 95.0}).model_dump_json()}),
                ("0-1", {"payload": _mk_flow().model_copy(update={"flow_id": "f_old", "end_timestamp": 80.0}).model_dump_json()}),  
            ]

        def xpending(self, stream, group):
            return self.pending_info

        def xinfo_groups(self, stream):
            return self.groups_info

        def xrevrange(self, stream, max, min, count):
            skip_from = max.lstrip("(") if max != "+" else None
            res = []
            for mid, fields in self.rev_entries:
                if skip_from and mid >= skip_from and max.startswith("("):
                    continue
                res.append((mid, fields))
            return res[:count]

    fake = FakeClientWithReplay()
    broker._client = fake

    upper = broker.replay_upper_bound("netguard.flows", "netguard-workers")
    assert upper == "3-0"

    replayed = broker.replay_recent("netguard.flows", Flow, horizon_s=10.0, before_id=upper, inclusive=False)
    assert [f.flow_id for f in replayed] == ["f_mid", "f_new"]

    fake.pending_info = {"pending": 0}
    assert broker.replay_upper_bound("netguard.flows", "netguard-workers") == "4-0"