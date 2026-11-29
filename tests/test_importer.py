import os
import pytest
import dpkt
from src.importer import load_pcap_file

def test_load_pcap_file_not_found():
    with pytest.raises(FileNotFoundError):
        load_pcap_file("data/file_does_not_exist.pcap")

def test_load_pcap_file_invalid_header(tmp_path):
    bad_pcap = tmp_path / "invalid.pcap"
    bad_pcap.write_bytes(b"this is not a valid pcap header")

    with pytest.raises(Exception):
        load_pcap_file(str(bad_pcap))

def test_load_pcap_file_valid():
    sample_path = os.path.join("data", "sample.pcap")
    if not os.path.exists(sample_path):
        pytest.skip("No file data/sample.pcap")

    file_obj, reader = load_pcap_file(sample_path)
    with file_obj:
        assert isinstance(reader, dpkt.pcap.Reader)