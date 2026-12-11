from datetime import datetime, timedelta
from analyzer import find_brute_force


def make_events(offsets):
    base = datetime(2026, 12, 5, 9, 0, 0)
    return [{"id": "4625", "time": base + timedelta(seconds=s), "computer": "WS01",
             "fields": {"IpAddress": "203.0.113.45", "TargetUserName": "admin"}}
            for s in offsets]


def test_burst_is_detected():
    assert find_brute_force(make_events([0, 2, 4, 6, 8]), threshold=5, window_seconds=60)


def test_slow_attempts_are_not_flagged():
    assert not find_brute_force(make_events([0, 100, 200, 300, 400]), threshold=5, window_seconds=60)