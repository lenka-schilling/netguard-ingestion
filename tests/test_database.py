from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from src import api, database
from src.config import load_config
from src.messages import DetectionResults
from src.models import Flow


@pytest.fixture(autouse=True)
def sqlite_db(tmp_path, monkeypatch):
    # testy działają na tymczasowym SQLite zamiast PostgreSQL z docker-compose
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(autocommit=False, autoflush=False, bind=engine))


def mk_flow(flow_id, ts, dst="10.0.0.20", packets=1, size=60):
    return Flow(flow_id=flow_id, start_timestamp=ts, end_timestamp=ts, src_ip="10.0.0.5", dst_ip=dst,
                src_port=40000, dst_port=80, protocol="TCP", packet_count=packets, byte_count=size).to_dict()


def mk_alert(detection_id, timestamp, **kw):
    d = dict(detection_id=detection_id, timestamp=timestamp, type="PORT_SCAN", severity="HIGH", confidence=0.8,
             source="10.0.0.5", destination="10.0.0.20", time_window_s=10, window_start=1000.0, window_end=1010.0,
             method="rule", feature_values={"unique_dst_ports": 120.0}, explanation="test")
    d.update(kw)
    return DetectionResults(**d)


def test_flows_are_saved_without_duplicates():
    database.save_flows([mk_flow("f1", 1000.0), mk_flow("f2", 1001.0)])
    database.save_flows([mk_flow("f1", 1000.0)])
    with database.SessionLocal() as s:
        assert s.query(database.FlowRecord).count() == 2


def test_config_is_saved():
    database.save_config(load_config())
    with database.SessionLocal() as s:
        (row,) = s.query(database.ConfigRecord).all()
    assert row.data["windows"]["sizes_s"] == [1, 10, 60]


@pytest.mark.parametrize("filters, expected", [
    ({"start": datetime(2026, 11, 11, tzinfo=timezone.utc)}, ["d3", "d2"]),
    ({"end": datetime(2026, 11, 11, 12)}, ["d2", "d1"]),   # bez strefy czasowej = UTC
    ({"start": datetime(2026, 11, 11), "severity": "low"}, ["d3"]),
])
def test_time_filter(filters, expected):
    t1 = datetime(2026, 11, 10, 10, 0, tzinfo=timezone.utc).timestamp()
    t2 = datetime(2026, 11, 11, 10, 0, tzinfo=timezone.utc).timestamp()
    t3 = datetime(2026, 11, 12, 10, 0, tzinfo=timezone.utc).timestamp()
    # celowo późniejszy, wspólny czas utworzenia — symulacja replayu starego PCAP-a
    created = "2026-12-08T12:00:00+00:00"
    database.save_alerts([
        mk_alert("d1", created, window_start=t1, window_end=t1 + 10),
        mk_alert("d2", created, window_start=t2, window_end=t2 + 10, severity="CRITICAL"),
        mk_alert("d3", created, window_start=t3, window_end=t3 + 10, severity="LOW"),
    ])
    assert [a["detection_id"] for a in database.get_alerts(**filters)] == expected


def test_time_filter_matches_overlapping_event_window():
    # alert trwa 10:00:00 - 10:00:30, filtr pyta o 10:00:15 - 10:00:20
    start_ts = datetime(2026, 11, 11, 10, 0, 0, tzinfo=timezone.utc).timestamp()
    database.save_alerts([
        mk_alert("d_overlap", "2026-12-08T12:00:00+00:00", window_start=start_ts, window_end=start_ts + 30),
    ])
    res = database.get_alerts(
        start=datetime(2026, 11, 11, 10, 0, 15, tzinfo=timezone.utc),
        end=datetime(2026, 11, 11, 10, 0, 20, tzinfo=timezone.utc),
    )
    assert [a["detection_id"] for a in res] == ["d_overlap"]

def test_traffic_stats_from_last_60_s():
    database.save_flows([
        mk_flow("old", 900.0),
        mk_flow("a", 1000.0, packets=3, size=300),
        mk_flow("b", 1030.0, dst="10.0.0.21", packets=3, size=300),
    ])
    database.save_alerts([mk_alert("d1", "2026-11-10T10:00:00+00:00"),
                          mk_alert("d2", "2026-11-11T10:00:00+00:00", type="DOS_LIKE", severity="CRITICAL")])
    assert api.current_traffic() == {
        "flows": 2,
        "packets_per_s": 0.1,
        "bytes_per_s": 10.0,
        "unique_destinations": 2,
        "alerts_by_type": {"PORT_SCAN": 1, "DOS_LIKE": 1},
        "alerts_by_severity": {"HIGH": 1, "CRITICAL": 1},
    }


def test_traffic_stats_empty_database():
    assert database.get_traffic_stats()["flows"] == 0

def test_get_flows_for_alert():
    database.save_flows([
        mk_flow("f1", 1002.0, packets=5),
        mk_flow("f2", 1000.0, packets=2),
        mk_flow("f3", 1005.0, packets=9),
    ])
    database.save_alerts([
        mk_alert("det_0001", "2026-11-10T10:00:00+00:00", flow_ids=["f1", "f2"]),
    ])
    res = database.get_flows_for_alert("det_0001")
    assert res["total_flow_ids"] == 2
    assert res["count"] == 2
    assert [f["flow_id"] for f in res["flows"]] == ["f2", "f1"]  # posortowane po start_timestamp


def test_get_flows_for_missing_alert():
    assert database.get_flows_for_alert("nonexistent_id") is None