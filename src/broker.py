import json
import logging
import os
import zlib
from typing import Optional, Type, TypeVar

import redis
from pydantic import BaseModel

logger = logging.getLogger("NetGuard.Broker")

ModelT = TypeVar("ModelT", bound=BaseModel)

DEFAULT_REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
FLOWS_STREAM = os.getenv("NETGUARD_FLOWS_STREAM", "netguard.flows")
DEFAULT_GROUP = os.getenv("NETGUARD_CONSUMER_GROUP", "netguard-workers")
PERSISTER_GROUP = os.getenv("NETGUARD_PERSISTER_GROUP", "flow-persister")
NUM_SHARDS = int(os.getenv("NETGUARD_SHARDS", "2"))

def shard_of(ip: str, num_shards: int = NUM_SHARDS) -> int:
    return zlib.crc32(ip.encode()) % num_shards

def flows_stream(role: str, shard: int, prefix: str = FLOWS_STREAM) -> str:
    if role not in ("src", "dst"):
        raise ValueError("role must be 'src' or 'dst'")
    return f"{prefix}.{role}.{shard}"

class RedisStreamBroker:
    """Lekki broker zdarzeń oparty o Redis Streams i grupy konsumenckie."""

    def __init__(self, url: str = DEFAULT_REDIS_URL):
        self.url = url
        self._client: Optional[redis.Redis] = None

    @property
    def client(self) -> redis.Redis:
        if self._client is None:
            self._client = redis.Redis.from_url(self.url, decode_responses=True)
        return self._client

    def ping(self) -> bool:
        try:
            return bool(self.client.ping())
        except Exception as exc:
            logger.warning("Redis ping failed (%s): %s", self.url, exc)
            return False

    def ensure_group(self, stream: str, group: str = DEFAULT_GROUP) -> None:
        try:
            self.client.xgroup_create(name=stream, groupname=group, id="0", mkstream=True)
            logger.info("Created consumer group '%s' on stream '%s'.", group, stream)
        except redis.ResponseError as exc:
            if "BUSYGROUP" in str(exc):
                return
            raise

    def publish_model(self, stream: str, model: BaseModel, maxlen: int = 100_000) -> str:
        payload = model.model_dump(mode="json")
        msg_id = self.client.xadd(
            name=stream,
            fields={"payload": json.dumps(payload)},
            maxlen=maxlen,
            approximate=True,
        )
        logger.debug("Published %s to %s (id=%s)", type(model).__name__, stream, msg_id)
        return msg_id

    def publish_batch(self, stream: str, models: list[BaseModel], maxlen: int = 100_000) -> int:
        if not models:
            return 0
        pipe = self.client.pipeline(transaction=False)
        for model in models:
            payload = model.model_dump_json()
            pipe.xadd(stream, {"payload": payload}, maxlen=maxlen, approximate=True)
        pipe.execute()
        return len(models)

    def publish_sharded(self, flows: list, num_shards: int = NUM_SHARDS, prefix: str = FLOWS_STREAM, maxlen: int = 100_000) -> int:
        if not flows:
            return 0
        pipe = self.client.pipeline(transaction=False)
        for f in flows:
            payload = f.model_dump_json()
            for role, ip in (("src", f.src_ip), ("dst", f.dst_ip)):
                pipe.xadd(flows_stream(role, shard_of(ip, num_shards), prefix), {"payload": payload}, maxlen=maxlen, approximate=True)
        pipe.execute()
        return len(flows)

    def replay_upper_bound(self, stream: str, group: str) -> Optional[str]:
        self.ensure_group(stream, group)
        summary = self.client.xpending(stream, group)
        if summary and summary.get("pending"):
            return summary["min"]
        for g in self.client.xinfo_groups(stream):
            if g["name"] == group:
                last = g["last-delivered-id"]
                return None if last in (None, "0-0") else last
        return None

    def replay_recent(self, stream: str, model_cls: Type[ModelT], horizon_s: float, batch: int = 1000, max_entries: int = 200_000, before_id: Optional[str] = None, inclusive: bool = False) -> list:
        out: list = []
        newest_end = None
        last_id = "+" if before_id is None else (before_id if inclusive else f"({before_id}")
        while len(out) < max_entries:
            entries = self.client.xrevrange(stream, max=last_id, min="-", count=batch)
            if not entries:
                break
            done = False
            for msg_id, fields in entries:
                last_id = f"({msg_id}"
                try:
                    obj = model_cls.model_validate(json.loads(fields["payload"]))
                except Exception:
                    continue
                end = obj.end_timestamp
                if newest_end is None or end > newest_end:
                    newest_end = end
                if end < newest_end - horizon_s:
                    done = True
                    break
                out.append(obj)
            if done:
                break
        out.reverse()
        return out

    def consume_models(
        self,
        stream: str,
        model_cls: Type[ModelT],
        group: str = DEFAULT_GROUP,
        consumer: str = "consumer-1",
        count: int = 16,
        block_ms: int = 500,
        pending: bool = False,
    ):
        """Generator zwracający krotki (msg_id, model_instance). Po przetworzeniu wywołaj ack()."""
        self.ensure_group(stream=stream, group=group)
        if pending:
            resp = self.client.xreadgroup(
                groupname=group,
                consumername=consumer,
                streams={stream: "0"},
                count=count
            )
        else:
            resp = self.client.xreadgroup(
                groupname=group,
                consumername=consumer,
                streams={stream: ">"},
                count=count,
                block=block_ms,
            )
        if not resp:
            return
        for _, entries in resp:
            yield from self._decode(stream, group, model_cls, entries)

    def claim_stale(
        self,
        stream: str,
        model_cls: Type[ModelT],
        group: str = DEFAULT_GROUP,
        consumer: str = "consumer-1",
        min_idle_ms: int = 30_000,
        count: int = 64,
    ):
        self.ensure_group(stream=stream, group=group)
        resp = self.client.xautoclaim(
            name=stream,
            groupname=group,
            consumername=consumer,
            min_idle_time=min_idle_ms,
            start_id="0-0",
            count=count,
        )
        entries = resp[1] if resp else []
        yield from self._decode(stream, group, model_cls, entries)

    def _decode(self, stream, group, model_cls, entries):
        for msg_id, fields in entries:
            if not fields:
                self.ack(stream, group, msg_id)
                continue
            raw_payload = fields.get("payload")
            if not raw_payload:
                logger.warning("Empty payload in stream %s (id=%s), acking.", stream, msg_id)
                self.ack(stream, group, msg_id)
                continue
            try:
                obj = model_cls.model_validate(json.loads(raw_payload))
            except Exception as exc:
                logger.error("Failed to decode message %s from %s: %s", msg_id, stream, exc)
                self.ack(stream, group, msg_id)
                continue
            yield msg_id, obj

    def ack(self, stream: str, group: str, msg_id: str) -> None:
        self.client.xack(stream, group, msg_id)