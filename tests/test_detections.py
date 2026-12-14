import pandas as pd

from src.analyzer.detection_engine import (
    detect_after_hours_logons,
    detect_brute_force,
    detect_lockouts,
    detect_password_spraying,
    detect_success_after_failures,
    run_all_detections,
)
from src.analyzer.event_parser import load_events

SAMPLE = "sample_logs/windows_security_sample.csv"


def make_events(rows):
    df = pd.DataFrame(
        rows,
        columns=["timestamp", "event_id", "username", "source_ip", "logon_type", "computer"],
    )
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    return df


def test_parser_loads_sample_events():
    events = load_events(SAMPLE)
    assert len(events) == 20
    assert str(events["timestamp"].dt.tz) == "UTC"


def test_brute_force_detected():
    alerts = detect_brute_force(load_events(SAMPLE))
    assert len(alerts) == 1
    assert alerts[0]["username"] == "jdoe"
    assert alerts[0]["severity"] == "HIGH"


def test_lockout_detected():
    alerts = detect_lockouts(load_events(SAMPLE))
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "ACCOUNT_LOCKOUT"


def test_success_after_failures_detected():
    alerts = detect_success_after_failures(load_events(SAMPLE))
    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "203.0.113.50"


def test_password_spraying_detected():
    alerts = detect_password_spraying(load_events(SAMPLE))
    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "203.0.113.77"


def test_after_hours_logon_uses_local_time():
    alerts = detect_after_hours_logons(load_events(SAMPLE))
    assert len(alerts) == 1
    assert alerts[0]["username"] == "alice"


def test_normal_working_hours_login_raises_no_alert():
    events = make_events(
        [("2026-12-01T09:00:00Z", 4624, "bob", "10.0.0.21", 2, "WS-01")]
    )
    assert len(run_all_detections(events)) == 0


def test_four_failures_do_not_trigger_brute_force():
    rows = [
        (f"2026-12-01T09:0{i}:00Z", 4625, "bob", "10.0.0.21", 3, "WS-01")
        for i in range(4)
    ]
    assert len(detect_brute_force(make_events(rows))) == 0


def test_slow_failures_outside_window_do_not_trigger_brute_force():
    rows = [
        (f"2026-12-01T0{i}:00:00Z", 4625, "bob", "10.0.0.21", 3, "WS-01")
        for i in range(5)
    ]
    assert len(detect_brute_force(make_events(rows))) == 0
    