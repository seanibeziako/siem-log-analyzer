"""
Privilege Escalation Detector
-----------------------------
Detects potential privilege escalation events by monitoring for:
- Special privilege assignments (Windows Event ID 4672)
- Account modifications (4720, 4728, 4732, 4756)
- Sudo usage in syslog
- Service installations
"""

import re


def detect_privilege_escalation(log_entries: list) -> list:
    """
    Analyze log entries for privilege escalation indicators.

    Uses targeted process name matching and regex patterns to avoid
    false positives from generic keyword matching.

    Args:
        log_entries: List of parsed log entry dictionaries.

    Returns:
        A list of alert dictionaries describing detected escalation events.
    """
    alerts = []

    # Windows Event IDs associated with privilege escalation
    escalation_event_ids = {
        "4672": "Special privileges assigned to new logon",
        "4720": "New user account created",
        "4728": "Member added to security-enabled global group",
        "4732": "Member added to security-enabled local group",
        "4756": "Member added to security-enabled universal group",
        "7045": "New service installed on system",
    }

    # Syslog process names that indicate privilege escalation tools
    escalation_processes = {"sudo", "su", "pkexec", "doas"}

    # Syslog message patterns indicating privilege changes
    escalation_patterns = [
        re.compile(r"session opened for user root", re.IGNORECASE),
        re.compile(r"COMMAND=", re.IGNORECASE),
        re.compile(r"pam_unix\(su:", re.IGNORECASE),
        re.compile(r"added to group", re.IGNORECASE),
        re.compile(r"privilege", re.IGNORECASE),
    ]

    for entry in log_entries:
        detected = False
        description = ""

        # Check Windows events
        if entry.get("source_type") == "windows_event":
            event_id = entry.get("event_id", "")
            if event_id in escalation_event_ids:
                detected = True
                target_user = entry.get("TargetUserName", "unknown")
                subject_user = entry.get("SubjectUserName", "unknown")
                description = (
                    f"{escalation_event_ids[event_id]} - "
                    f"Subject: {subject_user}, Target: {target_user}"
                )

        # Check syslog entries with targeted matching
        elif entry.get("source_type") == "syslog":
            message = entry.get("message", "")
            process_raw = entry.get("process", "")
            process_clean = process_raw.lower().rstrip(":")

            # Check if the process is a known privilege escalation tool
            if process_clean in escalation_processes:
                detected = True
                description = (
                    f"Privilege escalation tool used - "
                    f"Process: {process_raw}, "
                    f"Message: {message[:120]}"
                )

            # Check message against specific escalation patterns
            if not detected:
                for pattern in escalation_patterns:
                    if pattern.search(message):
                        detected = True
                        description = (
                            f"Potential privilege escalation - "
                            f"Process: {process_raw}, "
                            f"Message: {message[:120]}"
                        )
                        break

        if detected:
            # Determine severity based on the type of escalation
            severity = "MEDIUM"
            msg_lower = description.lower()
            if any(
                w in msg_lower
                for w in ["new user", "new service", "group"]
            ):
                severity = "HIGH"
            if "sudo" in msg_lower or "session opened for user root" in msg_lower:
                severity = "HIGH"
            if "special privileges" in msg_lower:
                severity = "MEDIUM"

            alerts.append({
                "rule": "Privilege Escalation",
                "severity": severity,
                "source": entry.get("hostname", "unknown"),
                "timestamp": entry.get("timestamp"),
                "description": description,
                "event_id": entry.get("event_id", "N/A"),
                "entries": [entry],
            })

    return alerts
