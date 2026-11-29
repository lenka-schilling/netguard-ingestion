import redis
from src.broker import RedisStreamBroker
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

    def xreadgroup(self, groupname, consumername, streams, count, block):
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