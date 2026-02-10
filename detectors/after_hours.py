"""
After-Hours Access Detector
----------------------------
Detects login activity outside of normal business hours.
Configurable business hours window (default: 07:00 - 19:00 local time).
Useful for identifying compromised accounts used during off-peak times.
"""

from datetime import time as dt_time


DEFAULT_BUSINESS_START = dt_time(7, 0)   # 07:00 AM
DEFAULT_BUSINESS_END = dt_time(19, 0)    # 07:00 PM


def detect_after_hours_access(
    log_entries: list,
    business_start: dt_time = DEFAULT_BUSINESS_START,
    business_end: dt_time = DEFAULT_BUSINESS_END,
) -> list:
    """
    Analyze log entries for authentication events occurring outside business hours.

    Args:
        log_entries: List of parsed log entry dictionaries.
        business_start: Start of business hours (default 07:00).
        business_end: End of business hours (default 19:00).

    Returns:
        A list of alert dictionaries for after-hours access events.
    """
    alerts = []

    # Keywords indicating login/authentication activity
    login_keywords = [
        "accepted password",
        "session opened",
        "logged on",
        "successful logon",
        "logon",
        "authentication success",
        "accepted publickey",
    ]

    # Windows Event IDs for successful logons
    logon_event_ids = {"4624", "4648"}

    for entry in log_entries:
        timestamp = entry.get("timestamp")
        if not timestamp:
            continue

        # Check if event is a login-type event
        is_login = False
        user = "unknown"

        if entry.get("source_type") == "syslog":
            message = entry.get("message", "").lower()
            if any(keyword in message for keyword in login_keywords):
                is_login = True
                import re
                user_match = re.search(
                    r"(?:user|for)\s+(\S+)", entry.get("message", "")
                )
                if user_match:
                    user = user_match.group(1)

        elif entry.get("source_type") == "windows_event":
            if entry.get("event_id") in logon_event_ids:
                is_login = True
                user = entry.get("TargetUserName", "unknown")

        if not is_login:
            continue

        # Check if the timestamp falls outside business hours
        event_time = timestamp.time() if hasattr(timestamp, "time") else None
        if event_time is None:
            continue

        is_after_hours = False
        if business_start <= business_end:
            # Normal case: business hours within the same day
            is_after_hours = event_time < business_start or event_time > business_end
        else:
            # Overnight business hours (unlikely but handled)
            is_after_hours = business_end < event_time < business_start

        # Also flag weekend access
        is_weekend = False
        if hasattr(timestamp, "weekday"):
            is_weekend = timestamp.weekday() >= 5  # Saturday=5, Sunday=6

        if is_after_hours or is_weekend:
            time_detail = ""
            if is_weekend:
                day_name = timestamp.strftime("%A")
                time_detail = f"Weekend ({day_name}) "
            if is_after_hours:
                time_detail += f"after-hours ({event_time.strftime('%H:%M:%S')})"

            severity = "MEDIUM"
            if is_weekend and is_after_hours:
                severity = "HIGH"

            alerts.append({
                "rule": "After-Hours Access",
                "severity": severity,
                "source": entry.get("hostname", "unknown"),
                "user": user,
                "timestamp": timestamp,
                "description": (
                    f"{time_detail.strip()} login detected - "
                    f"User: {user} on {entry.get('hostname', 'unknown')} "
                    f"at {timestamp.strftime('%Y-%m-%d %H:%M:%S')}"
                ),
                "entries": [entry],
            })

    return alerts
