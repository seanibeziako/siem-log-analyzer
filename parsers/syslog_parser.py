"""
Syslog Parser
-------------
Parses standard syslog-formatted log entries (RFC 3164 / RFC 5424 style).
Extracts timestamp, hostname, process, and message fields.
"""

import re
from datetime import datetime
from typing import Optional


# Standard syslog pattern: Month Day HH:MM:SS hostname process[pid]: message
SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<process>[\w\-\.]+)"
    r"(?:\[(?P<pid>\d+)\])?"
    r":\s+(?P<message>.+)$"
)


def parse_syslog_line(line: str) -> Optional[dict]:
    """
    Parse a single syslog line into a structured dictionary.

    Args:
        line: A raw syslog log line.

    Returns:
        A dictionary with parsed fields, or None if the line cannot be parsed.
    """
    line = line.strip()
    if not line:
        return None

    match = SYSLOG_PATTERN.match(line)
    if not match:
        return None

    data = match.groupdict()

    # Parse the timestamp - syslog timestamps lack the year, so we assume current year
    try:
        timestamp_str = data["timestamp"]
        current_year = datetime.now().year
        parsed_time = datetime.strptime(
            f"{current_year} {timestamp_str}", "%Y %b %d %H:%M:%S"
        )
        data["timestamp"] = parsed_time
    except ValueError:
        data["timestamp"] = None

    data["source_type"] = "syslog"
    data["raw"] = line

    return data


def parse_syslog_file(filepath: str) -> list:
    """
    Parse an entire syslog file.

    Args:
        filepath: Path to the syslog file.

    Returns:
        A list of parsed log entry dictionaries.
    """
    entries = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        for line_num, line in enumerate(f, start=1):
            parsed = parse_syslog_line(line)
            if parsed:
                parsed["line_number"] = line_num
                parsed["source_file"] = filepath
                entries.append(parsed)
    return entries
