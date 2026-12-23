"""Offline scheduling exercise. Production checkers continue using their own clocks."""
from apps.autopilot.live_monitor import due_at


def schedule_week():
    """Compare the local scheduler against an independent seven-day timeline."""
    record = dict(status="current", checked_at=0, verified=True)
    attempts = []
    transitions = {96: "unavailable", 97: "current", 193: "changed", 289: "current",
                   385: "current", 481: "current", 577: "current"}
    for quarter in range(1, 673):
        now = quarter * 900
        if due_at(record, False, now):
            if quarter not in transitions:
                raise ValueError("Unexpected scheduled check")
            attempts.append(quarter)
            record.update(status=transitions[quarter], checked_at=now)
        if quarter == 577:
            record["status"] = "off"
    if attempts != list(transitions) or due_at(record, False, 8 * 86400):
        raise ValueError("Unexpected monitoring cadence")
    return dict(simulated=True, days=7, intervals=672, scheduled_checks=len(attempts),
                retry_minutes=(attempts[1] - attempts[0]) * 15, after_stop=0)
