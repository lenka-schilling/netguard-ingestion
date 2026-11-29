import pytest
from src.messages import WindowFeatures
from src.baseline import quantile, build_baseline, quality_warnings, typical_profile, suggest_groups, abnormal_section

def _wf(key: str, val: float, w: int = 10, key_type: str = "src_ip") -> WindowFeatures:
    return WindowFeatures(
        key_type=key_type,
        key=key,
        window_size_s=w,
        window_start=1000.0,
        window_end=1000.0 + w,
        features={"connections": val},
    )

def test_quantile_interpolation_and_empty():
    assert quantile([10.0, 20.0, 30.0, 40.0], 0.5) == pytest.approx(25.0)
    assert quantile([10.0, 20.0, 30.0, 40.0], 0.0) == 10.0
    assert quantile([10.0, 20.0, 30.0, 40.0], 1.0) == 40.0

    with pytest.raises(ValueError):
        quantile([], 0.5)

def test_build_baseline_per_host_profiles_and_typical_quantile():
    windows = (
        [_wf("10.0.0.1", 10.0) for _ in range(5)]
        + [_wf("10.0.0.2", 20.0) for _ in range(5)]
        + [_wf("10.0.0.3", 30.0) for _ in range(5)]
    )
    bl = build_baseline(windows, features=["connections"], window_sizes=[10], min_host_samples=5, typical_host_quantile=0.5)

    assert bl.meta["hosts_total"] == 3
    assert bl.meta["hosts_with_profile"] == 3
    assert bl.meta["typical_from_pooled_samples"] == []
    assert bl.stats["connections"][10].p99 == pytest.approx(20.0)

def test_build_baseline_falls_back_to_pooled_when_too_few_hosts():
    windows = [_wf("10.0.0.1", 50.0) for _ in range(5)] + [_wf("10.0.0.2", 10.0)]
    bl = build_baseline(windows, features=["connections"], window_sizes=[10], min_host_samples=5)

    assert "connections/10s" in bl.meta["typical_from_pooled_samples"]
    assert bl.stats["connections"][10].n == 6
    assert bl.stats["connections"][10].n_keys == 2

def test_quality_warnings_empty_and_low_samples():
    empty_bl = build_baseline([], features=["connections"], window_sizes=[10])
    assert quality_warnings(empty_bl) == ["baseline is empty: no windows in the chosen period"]

    windows = [_wf(f"10.0.0.{i}", 0.0) for i in range(4) for _ in range(5)]
    bl = build_baseline(windows, features=["connections"], window_sizes=[10], min_host_samples=5)
    warns = quality_warnings(bl, min_samples=100, min_keys=10)

    assert any("only 20 samples" in w for w in warns)
    assert any("from 4 hosts" in w for w in warns)
    assert any("p99 = 0" in w for w in warns)

def test_suggest_groups_and_abnormal_section():
    windows = (
        [_wf("10.0.0.1", 10.0) for _ in range(5)]
        + [_wf("10.0.0.2", 10.0) for _ in range(5)]
        + [_wf("10.0.0.3", 10.0) for _ in range(5)]
        + [_wf("10.0.0.99", 50.0) for _ in range(5)]
        + [_wf("10.0.0.250", 50000.0) for _ in range(5)]
    )
    bl = build_baseline(windows, features=["connections"], window_sizes=[10], min_host_samples=5, typical_host_quantile=0.5)

    assert typical_profile(bl, ["connections"], [10]) == {"connections": {10: 10.0}}

    groups = suggest_groups(bl, ["connections"], [10], multiplier=2.0, min_values={"connections": 5.0})
    assert "10.0.0.250" in groups["excluded"]["hosts"]
    assert groups["excluded"]["enabled"] is False
    assert any("10.0.0.99" in g["hosts"] and g["enabled"] is True for k, g in groups.items() if k != "excluded")

    section = abnormal_section(bl, ["connections"], [10], multiplier=2.0, min_values={"connections": 5.0})
    assert section["windows"] == [10]
    assert section["baseline"] == {"connections": {10: 10.0}}
    assert "excluded" in section["groups"]