import os
import socket
import dpkt
import pytest
from src.models import Flow
from src.extractor import inet_to_str, is_valid_port, flags_to_str, is_syn_ack, extract_flows

def _build_tcp_frame(src_ip: str, dst_ip: str, sport: int, dport: int, flags: int) -> bytes:
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, data=b"hello")
    ip = dpkt.ip.IP(src=socket.inet_aton(src_ip), dst=socket.inet_aton(dst_ip), p=dpkt.ip.IP_PROTO_TCP, data=tcp,)
    ip.len = len(ip)
    eth = dpkt.ethernet.Ethernet(
        src=b"\xaa\xbb\xcc\xdd\xee\x01",
        dst=b"\xaa\xbb\xcc\xdd\xee\x02",
        type=dpkt.ethernet.ETH_TYPE_IP,
        data=ip,
    )
    return bytes(eth)

def _write_pcap(path, packets: list[tuple[float, bytes]]) -> str:
    with open(path, "wb") as f:
        writer = dpkt.pcap.Writer(f)
        for ts, frame in packets:
            writer.writepkt(frame, ts=ts)
        writer.close()
    return str(path)

def test_is_valid_port():
    assert is_valid_port(0) is True
    assert is_valid_port(80) is True
    assert is_valid_port(65535) is True
    assert is_valid_port(-1) is False
    assert is_valid_port(65536) is False
    assert is_valid_port("80") is False
    assert is_valid_port(None) is False

def test_inet_to_str():
    raw_ipv4 = socket.inet_pton(socket.AF_INET, "127.0.0.1")
    raw_ipv6 = socket.inet_pton(socket.AF_INET6, "::1")
    assert inet_to_str(raw_ipv4) == "127.0.0.1"
    assert inet_to_str(raw_ipv6) == "::1"
    assert inet_to_str(b"invalid_bytes") is None

def test_flags_helpers():
    syn_ack = dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK
    assert is_syn_ack(syn_ack) is True
    assert is_syn_ack(dpkt.tcp.TH_SYN) is False
    assert flags_to_str(syn_ack) == "SYN,ACK"
    assert flags_to_str(0) is None

def test_extract_flows_aggregates_bidirectional_tcp_and_flags(tmp_path):
    pkt1 = _build_tcp_frame("10.0.0.1", "10.0.0.2", 50000, 443, dpkt.tcp.TH_SYN)
    pkt2 = _build_tcp_frame("10.0.0.2", "10.0.0.1", 443, 50000, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK)
    pkt3 = _build_tcp_frame("10.0.0.1", "10.0.0.2", 50000, 443, dpkt.tcp.TH_ACK)

    pcap_path = _write_pcap(tmp_path / "session.pcap", [(100.0, pkt1), (100.1, pkt2), (100.2, pkt3)])
    flows = list(extract_flows(pcap_path))

    assert len(flows) == 1
    f = flows[0]
    assert f["src_ip"] == "10.0.0.1"
    assert f["dst_ip"] == "10.0.0.2"
    assert f["packet_count"] == 3
    assert f["duration"] == pytest.approx(0.2)
    assert f["tcp_flags"] == "SYN,ACK"

def test_extract_flows_flushes_on_rst(tmp_path):
    pkt_syn = _build_tcp_frame("10.0.0.1", "10.0.0.2", 50000, 80, dpkt.tcp.TH_SYN)
    pkt_rst = _build_tcp_frame("10.0.0.2", "10.0.0.1", 80, 50000, dpkt.tcp.TH_RST | dpkt.tcp.TH_ACK)
    pkt_new = _build_tcp_frame("10.0.0.1", "10.0.0.2", 50000, 80, dpkt.tcp.TH_SYN)

    pcap_path = _write_pcap(tmp_path / "rst.pcap", [(10.0, pkt_syn), (10.05, pkt_rst), (10.1, pkt_new)])
    flows = list(extract_flows(pcap_path))

    assert len(flows) == 2
    assert flows[0]["packet_count"] == 2
    assert flows[1]["packet_count"] == 1

def test_extract_flows_valid_pcap():
    sample_path = os.path.join("data", "sample.pcap")
    if not os.path.exists(sample_path):
        pytest.skip("No file data/sample.pcap")

    flows = list(extract_flows(sample_path))
    assert len(flows) > 0

    required_keys = {
        "flow_id", "ingested_at", "start_timestamp", "duration",
        "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
        "packet_count", "byte_count",
    }    
    assert required_keys.issubset(flows[0].keys())

def test_extract_flows_missing_file_yields_nothing():
    flows = list(extract_flows("data/file_does_not_exist.pcap"))
    assert flows == []

def test_extract_flows_orders_output_by_end_timestamp_and_evicts_when_full(tmp_path):
    pcap_path = _write_pcap(
        tmp_path / "order.pcap",
        [
            (100.0, _build_tcp_frame("10.0.0.1", "10.0.0.2", 1111, 80, dpkt.tcp.TH_SYN)),
            (100.2, _build_tcp_frame("10.0.0.3", "10.0.0.4", 2222, 80, dpkt.tcp.TH_RST)),
            (100.5, _build_tcp_frame("10.0.0.1", "10.0.0.2", 1111, 80, dpkt.tcp.TH_ACK)),
        ],
    )

    flows = list(extract_flows(pcap_path, idle_timeout_s=1.0))

    assert len(flows) == 2
    assert [fl["end_timestamp"] for fl in flows] == [100.2, 100.5]
    assert all(fl["ingested_at"] for fl in flows)