"""Автотесты для threat_monitor.py (pytest, не менее трёх тестов)."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from threat_monitor import (
    MockVTClient, MockVulnersClient,
    analyze_alerts, analyze_dns, compute_risk_score,
    correlate_threats, load_suricata_logs, risk_level_from_score,
)


def test_risk_score_zero():
    """При нулевых факторах оценка риска равна нулю."""
    assert compute_risk_score(0, 0, 0, 5) == 0.0


def test_risk_score_max():
    """При максимальных факторах оценка риска равна 100."""
    assert compute_risk_score(10, 10, 20, 1) == pytest.approx(100.0)


def test_risk_score_clamps_overflow():
    """Значения выше потолков не дают оценку больше 100."""
    assert compute_risk_score(999, 999, 999, 1) == pytest.approx(100.0)


@pytest.mark.parametrize("score,level", [
    (0, "low"), (24.99, "low"),
    (25, "medium"), (49.99, "medium"),
    (50, "high"), (74.99, "high"),
    (75, "critical"), (100, "critical"),
])
def test_risk_levels(score, level):
    """Проверяет границы уровней риска."""
    assert risk_level_from_score(score) == level


def test_analyze_dns_counts_threshold():
    """DNS-запросы считаются по src_ip, порог отсекает редкие IP."""
    events = [
        {"event_type": "dns", "src_ip": "1.1.1.1"},
        {"event_type": "dns", "src_ip": "1.1.1.1"},
        {"event_type": "dns", "src_ip": "1.1.1.1"},
        {"event_type": "dns", "src_ip": "2.2.2.2"},
        {"event_type": "alert", "src_ip": "3.3.3.3"},
    ]
    res = analyze_dns(events, threshold=2)
    assert res["counts"]["1.1.1.1"] == 3
    assert res["counts"]["2.2.2.2"] == 1
    assert [s["src_ip"] for s in res["suspicious"]] == ["1.1.1.1"]


def test_analyze_alerts_filters_severity():
    """Алерты с severity > 2 отфильтровываются."""
    events = [
        {"event_type": "alert", "src_ip": "1.1.1.1",
         "alert": {"signature": "S1", "severity": 1, "category": "Malware"}},
        {"event_type": "alert", "src_ip": "2.2.2.2",
         "alert": {"signature": "S2", "severity": 3, "category": "Policy"}},
    ]
    alerts = analyze_alerts(events)
    assert len(alerts) == 1
    assert alerts[0]["src_ip"] == "1.1.1.1"


def test_load_logs_missing_file(tmp_path):
    """Отсутствующий файл логов возвращает пустой список."""
    assert load_suricata_logs(tmp_path / "nope.json") == []


def test_load_logs_skips_corrupt_lines(tmp_path):
    """Битые строки JSON пропускаются, валидные — загружаются."""
    p = tmp_path / "eve.json"
    p.write_text(
        '{"event_type":"dns","src_ip":"1.1.1.1"}\n'
        '---broken---\n'
        '{"event_type":"dns","src_ip":"2.2.2.2"}\n',
        encoding="utf-8",
    )
    assert len(load_suricata_logs(p)) == 2


def test_correlate_threats_end_to_end():
    """Сквозная корреляция: угрозы формируются, скор и уровень валидны."""
    alerts = [
        {"src_ip": "1.1.1.1", "severity": 1, "category": "Malware",
         "signature": "S1", "dest_ip": "", "timestamp": ""},
        {"src_ip": "2.2.2.2", "severity": 2, "category": "Scan",
         "signature": "S2", "dest_ip": "", "timestamp": ""},
    ]
    dns_counts = {"1.1.1.1": 10, "2.2.2.2": 2}
    threats = correlate_threats(
        alerts, dns_counts, MockVTClient(), MockVulnersClient(),
        cvss_threshold=7.0,
    )
    assert len(threats) == 2
    for t in threats:
        assert t["risk_level"] in ("low", "medium", "high", "critical")
        assert 0.0 <= t["risk_score"] <= 100.0
        assert t["src_ip"] in ("1.1.1.1", "2.2.2.2")

    high = next(t for t in threats if t["src_ip"] == "1.1.1.1")
    low = next(t for t in threats if t["src_ip"] == "2.2.2.2")
    assert high["risk_score"] >= low["risk_score"]
