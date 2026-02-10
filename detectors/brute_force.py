"""
Brute Force Detector
--------------------
Detects brute-force login attempts by identifying multiple failed authentication
events from the same source within a configurable time window.
"""

from collections import defaultdict
from datetime import timedelta


# Default thresholds
DEFAULT_FAILED_THRESHOLD = 5       # Number of failed attempts to trigger alert
DEFAULT_TIME_WINDOW_MINUTES = 10   # Time window in minutes


def detect_brute_force(
    log_entries: list,
    threshold: int = DEFAULT_FAILED_THRESHOLD,
    window_minutes: int = DEFAULT_TIME_WINDOW_MINUTES,
) -> list:
    """
    Analyze log entries for brute-force login patterns.

    Looks for multiple failed authentication attempts from the same source
    IP or username within a sliding time window.

    Args:
        log_entries: List of parsed log entry dictionaries.
        threshold: Minimum failed attempts to trigger an alert.
        window_minutes: Time window in minutes for grouping attempts.

    Returns:
        A list of alert dictionaries describing detected brute-force attempts.
    """
    alerts = []
    failed_attempts = defaultdict(list)

    for entry in log_entries:
        is_failed = False
        source_key = None

        # Check syslog entries for authentication failures
        if entry.get("source_type") == "syslog":
            message = entry.get("message", "").lower()
            if any(
                keyword in message
                for keyword in [
                    "failed password",
                    "authentication failure",
                    "invalid user",
                    "failed login",
                    "access denied",
                    "login failed",
                ]
            ):
                is_failed = True
                # Try to extract source IP or username from message
                source_key = entry.get("hostname", "unknown")
                import re
                ip_match = re.search(r"from\s+(\d+\.\d+\.\d+\.\d+)", entry.get("message", ""))
                if ip_match:
                    source_key = ip_match.group(1)
                user_match = re.search(
                    r"(?:user|for)\s+(\S+)", entry.get("message", "")
                )
                if user_match:
                    source_key = f"{source_key}:{user_match.group(1)}"

        # Check Windows Event Log entries for failed logons (Event ID 4625)
        elif entry.get("source_type") == "windows_event":
            if entry.get("event_id") == "4625":
                is_failed = True
                src_ip = entry.get("IpAddress", entry.get("hostname", "unknown"))
                username = entry.get("TargetUserName", "unknown")
                source_key = f"{src_ip}:{username}"

        if is_failed and source_key and entry.get("timestamp"):
            failed_attempts[source_key].append(entry)

    # Analyze grouped failures for threshold violations
    window = timedelta(minutes=window_minutes)

    for source_key, attempts in failed_attempts.items():
        # Sort by timestamp
        attempts.sort(key=lambda x: x.get("timestamp") or 0)

        # Sliding window analysis
        for i in range(len(attempts)):
            window_end = attempts[i].get("timestamp")
            if not window_end:
                continue
            window_end = window_end + window

            # Count attempts within window
            window_attempts = [
                a for a in attempts[i:]
                if a.get("timestamp") and a["timestamp"] <= window_end
            ]

            if len(window_attempts) >= threshold:
                alerts.append({
                    "rule": "Brute Force Attempt",
                    "severity": "HIGH",
                    "source": source_key,
                    "count": len(window_attempts),
                    "first_seen": attempts[i].get("timestamp"),
                    "last_seen": window_attempts[-1].get("timestamp"),
                    "description": (
                        f"{len(window_attempts)} failed login attempts from "
                        f"{source_key} within {window_minutes} minutes"
                    ),
                    "entries": window_attempts,
                })
                break  # One alert per source key

    return alerts
