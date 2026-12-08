import logging
import os
from datetime import datetime, timezone
from typing import Optional
from dotenv import load_dotenv

from sqlalchemy import JSON, Column, Float, Integer, String, Text, create_engine, func
from sqlalchemy.orm import declarative_base, sessionmaker

from src.config import Config
from src.messages import DetectionResults

logger = logging.getLogger("NetGuard.Database")

# Connection string matching your docker-compose.yml settings:
# postgresql://<user>:<password>@<host>:<port>/<database_name>
load_dotenv()
DATABASE_URL = os.environ["DATABASE_URL"]

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class AlertRecord(Base):
    """Defines the 'alerts' table structure inside PostgreSQL."""
    __tablename__ = "alerts"

    detection_id = Column(String, primary_key=True, index=True)
    timestamp = Column(String, nullable=False, index=True)
    type = Column(String, nullable=False, index=True)
    severity = Column(String, nullable=False, index=True)
    confidence = Column(Float, nullable=False)
    source = Column(String, nullable=True, index=True)
    destination = Column(String, nullable=True, index=True)
    time_window_s = Column(Integer, nullable=False)
    window_start = Column(Float, nullable=False, index=True)
    window_end = Column(Float, nullable=False, index=True)
    method = Column(String, nullable=False)
    feature_values = Column(JSON, nullable=False)
    explanation = Column(Text, nullable=False)
    flow_ids = Column(JSON, nullable=True)
    latency_ms = Column(Float, nullable=True)

    def to_dict(self) -> dict:
        return {
            "detection_id": self.detection_id,
            "timestamp": self.timestamp,
            "type": self.type,
            "severity": self.severity,
            "confidence": self.confidence,
            "source": self.source,
            "destination": self.destination,
            "time_window_s": self.time_window_s,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "method": self.method,
            "feature_values": self.feature_values,
            "explanation": self.explanation,
            "flow_ids": self.flow_ids or [],
            "latency_ms": self.latency_ms,
        }


class FlowRecord(Base):
    """Defines the 'flows' table (normalized flows from the extractor or simulator)."""
    __tablename__ = "flows"

    flow_id = Column(String, primary_key=True, index=True)
    ingested_at = Column(String, nullable=False)
    start_timestamp = Column(Float, nullable=False, index=True)
    end_timestamp = Column(Float, nullable=False)
    duration = Column(Float, nullable=False)
    src_ip = Column(String, nullable=False)
    dst_ip = Column(String, nullable=False)
    src_port = Column(Integer, nullable=False)
    dst_port = Column(Integer, nullable=False)
    protocol = Column(String, nullable=False)
    packet_count = Column(Integer, nullable=False)
    byte_count = Column(Integer, nullable=False)
    tcp_flags = Column(String, nullable=True)

    def to_dict(self) -> dict:
        return {
            "flow_id": self.flow_id,
            "ingested_at": self.ingested_at,
            "start_timestamp": self.start_timestamp,
            "end_timestamp": self.end_timestamp,
            "duration": self.duration,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "tcp_flags": self.tcp_flags,
        }


class ConfigRecord(Base):
    """Defines the 'configuration' table (detection configuration used for a run)."""
    __tablename__ = "configuration"

    saved_at = Column(String, primary_key=True)
    data = Column(JSON, nullable=False)

_initialized_engine = None


def init_db() -> None:
    """Creates the 'alerts', 'flows' and 'configuration' tables in PostgreSQL if they do not exist yet."""
    global _initialized_engine
    if _initialized_engine is engine:
        return
    Base.metadata.create_all(bind=engine)
    _initialized_engine = engine
    logger.info("Database initialized (tables 'alerts', 'flows', 'configuration' ready).")


def _normalize_flow(flow) -> dict:
    if hasattr(flow, "flow"):
        flow = flow.flow
    if isinstance(flow, dict):
        data = dict(flow)
    elif hasattr(flow, "model_dump"):
        data = flow.model_dump()
    elif hasattr(flow, "to_dict"):
        data = flow.to_dict()
    else:
        data = {
            k: getattr(flow, k)
            for k in (
                "flow_id",
                "ingested_at",
                "start_timestamp",
                "end_timestamp",
                "duration",
                "src_ip",
                "dst_ip",
                "src_port",
                "dst_port",
                "protocol",
                "packet_count",
                "byte_count",
                "tcp_flags",
            )
            if hasattr(flow, k)
        }

    if data.get("duration") is None:
        start = data.get("start_timestamp")
        end = data.get("end_timestamp")
        if start is not None and end is not None:
            data["duration"] = max(0.0, float(end) - float(start))
        else:
            data["duration"] = 0.0
    return data  

def _dialect_insert():
    if engine.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    return insert

def save_flows(flows) -> int:
    """Saves extracted or simulated flows (dicts, Flow or SimulatedFlow) into PostgreSQL."""
    flow_list = list(flows)
    if not flow_list:
        return 0

    init_db()
    columns = [c.name for c in FlowRecord.__table__.columns]
    rows = []
    for flow in flow_list:
        data = _normalize_flow(flow)
        rows.append({c: data.get(c) for c in columns})
    insert = _dialect_insert()
    with SessionLocal() as session:
        session.execute(insert(FlowRecord.__table__).on_conflict_do_nothing(), rows)
        session.commit()

    logger.info("Saved %d flow(s) to PostgreSQL.", len(flow_list))
    return len(flow_list)


def save_config(cfg: Config) -> None:
    """Saves the detection configuration used for this run."""
    init_db()
    with SessionLocal() as session:
        session.add(ConfigRecord(saved_at=datetime.now(timezone.utc).isoformat(), data=cfg.model_dump(mode="json")))
        session.commit()


def save_alerts(alerts: list[DetectionResults]) -> int:
    """Saves a list of DetectionResults into PostgreSQL."""
    if not alerts:
        return 0

    init_db()
    with SessionLocal() as session:
        for alert in alerts:
            record = AlertRecord(
                detection_id=alert.detection_id,
                timestamp=alert.timestamp,
                type=str(alert.type),
                severity=str(alert.severity),
                confidence=alert.confidence,
                source=alert.source,
                destination=alert.destination,
                time_window_s=alert.time_window_s,
                window_start=alert.window_start,
                window_end=alert.window_end,
                method=alert.method,
                feature_values=alert.feature_values,
                explanation=alert.explanation,
                flow_ids=alert.flow_ids,
                latency_ms=alert.latency_ms,
            )
            # merge() inserts new alerts and safely updates existing ones if you re-run the same PCAP
            session.merge(record)
        session.commit()

    logger.info("Saved %d alert(s) to PostgreSQL.", len(alerts))
    return len(alerts)


def get_alerts(
    severity: Optional[str] = None,
    alert_type: Optional[str] = None,
    source: Optional[str] = None,
    destination: Optional[str] = None,
    limit: int = 100,
    start: Optional[datetime] = None,
    end: Optional[datetime] = None,
) -> list[dict]:
    """Fetches saved alerts from PostgreSQL with optional filters."""
    init_db()
    with SessionLocal() as session:
        query = session.query(AlertRecord)

        # filter by event time interval [window_start, window_end] overlapping [start, end]
        if start:
            query = query.filter(AlertRecord.window_end >= _epoch_utc(start))
        if end:
            query = query.filter(AlertRecord.window_start <= _epoch_utc(end))
        if severity:
            query = query.filter(AlertRecord.severity == severity.upper())
        if alert_type:
            query = query.filter(AlertRecord.type == alert_type.upper())
        if source:
            query = query.filter(AlertRecord.source == source)
        if destination:
            query = query.filter(AlertRecord.destination == destination)

        records = query.order_by(AlertRecord.window_end.desc(), AlertRecord.timestamp.desc()).limit(limit).all()
        return [r.to_dict() for r in records]


def _epoch_utc(dt: datetime) -> float:
    # a datetime without a timezone is treated as UTC
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).timestamp()


TRAFFIC_WINDOW_S = 60


def get_traffic_stats() -> dict:
    """Current traffic from the last 60 s and alert counts by type and severity.
    'Now' is the newest flow in the database, so the stats also make sense for old PCAP files."""
    init_db()
    with SessionLocal() as session:
        latest = session.query(func.max(FlowRecord.start_timestamp)).scalar()
        flows = packets = bytes_ = destinations = 0
        if latest is not None:
            flows, packets, bytes_, destinations = session.query(
                func.count(FlowRecord.flow_id),
                func.coalesce(func.sum(FlowRecord.packet_count), 0),
                func.coalesce(func.sum(FlowRecord.byte_count), 0),
                func.count(func.distinct(FlowRecord.dst_ip)),
            ).filter(FlowRecord.start_timestamp > latest - TRAFFIC_WINDOW_S).one()

        by_type = dict(session.query(AlertRecord.type, func.count()).group_by(AlertRecord.type).all())
        by_severity = dict(session.query(AlertRecord.severity, func.count()).group_by(AlertRecord.severity).all())

    return {
        "flows": flows,
        "packets_per_s": round(packets / TRAFFIC_WINDOW_S, 3),
        "bytes_per_s": round(bytes_ / TRAFFIC_WINDOW_S, 3),
        "unique_destinations": destinations,
        "alerts_by_type": by_type,
        "alerts_by_severity": by_severity,
    }


def get_alert_by_id(detection_id: str) -> Optional[dict]:
    """Fetches a single alert by its detection_id."""
    init_db()
    with SessionLocal() as session:
        record = session.query(AlertRecord).filter(AlertRecord.detection_id == detection_id).first()
        return record.to_dict() if record else None

def get_flows_for_alert(detection_id: str, limit: int = 100) -> Optional[dict]:
    """Fetches flows linked to a specific alert via its stored flow_ids (F15 traceability)."""
    init_db()
    with SessionLocal() as session:
        alert = session.query(AlertRecord).filter(AlertRecord.detection_id == detection_id).first()
        if not alert:
            return None

        flow_ids = list(alert.flow_ids or [])
        if not flow_ids:
            return {
                "detection_id": detection_id,
                "total_flow_ids": 0,
                "count": 0,
                "flows": [],
            }

        records = (
            session.query(FlowRecord)
            .filter(FlowRecord.flow_id.in_(flow_ids[:500]))
            .order_by(FlowRecord.start_timestamp.asc())
            .limit(limit)
            .all()
        )
        return {
            "detection_id": detection_id,
            "total_flow_ids": len(flow_ids),
            "count": len(records),
            "flows": [r.to_dict() for r in records],
        }

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    init_db()
    print("SUCCESS: Connected to PostgreSQL and created the 'alerts' table!")