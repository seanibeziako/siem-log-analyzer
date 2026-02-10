"""
Firewall Log Parser
-------------------
Parses CSV-formatted firewall log entries.
Handles common fields: timestamp, source IP, destination IP, port, protocol, action.
"""

import csv
from datetime import datetime
from typing import Optional


# Expected CSV column headers (case-insensitive matching)
EXPECTED_HEADERS = {
    "timestamp": ["timestamp", "date", "time", "datetime", "date_time"],
    "src_ip": ["src_ip", "source_ip", "source", "src", "srcip", "source_address"],
    "dst_ip": ["dst_ip", "dest_ip", "destination", "dst", "dstip", "destination_address"],
    "src_port": ["src_port", "source_port", "sport"],
    "dst_port": ["dst_port", "dest_port", "destination_port", "dport", "port"],
    "protocol": ["protocol", "proto"],
    "action": ["action", "status", "result", "disposition"],
    "bytes_sent": ["bytes_sent", "bytes_out", "sent_bytes", "bytesin"],
    "bytes_received": ["bytes_received", "bytes_in", "recv_bytes", "bytesout"],
}


def _match_header(header: str) -> Optional[str]:
    """
    Match a CSV header to a standardized field name.

    Args:
        header: The raw CSV header string.

    Returns:
        The standardized field name, or None if no match is found.
    """
    header_lower = header.strip().lower()
    for field_name, aliases in EXPECTED_HEADERS.items():
        if header_lower in aliases:
            return field_name
    return None


def parse_firewall_line(row: dict, header_map: dict) -> Optional[dict]:
    """
    Parse a single CSV row into a standardized firewall log entry.

    Args:
        row: A dictionary from csv.DictReader.
        header_map: Mapping from original headers to standardized names.

    Returns:
        A dictionary with parsed fields, or None if essential fields are missing.
    """
    data = {}

    for original_header, standard_name in header_map.items():
        value = row.get(original_header, "").strip()
        data[standard_name] = value

    # Parse timestamp
    if "timestamp" in data and data["timestamp"]:
        for fmt in [
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S",
            "%m/%d/%Y %H:%M:%S",
            "%d/%m/%Y %H:%M:%S",
            "%Y/%m/%d %H:%M:%S",
            "%b %d %Y %H:%M:%S",
        ]:
            try:
                data["timestamp"] = datetime.strptime(data["timestamp"], fmt)
                break
            except ValueError:
                continue

    # Validate essential fields
    if not data.get("src_ip") and not data.get("dst_ip"):
        return None

    data["source_type"] = "firewall"

    return data


def parse_firewall_file(filepath: str) -> list:
    """
    Parse a CSV firewall log file.

    Args:
        filepath: Path to the CSV file.

    Returns:
        A list of parsed firewall log entry dictionaries.
    """
    entries = []

    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        # Detect delimiter
        sample = f.read(2048)
        f.seek(0)

        # Simple delimiter detection
        if sample.count("\t") > sample.count(","):
            delimiter = "\t"
        else:
            delimiter = ","

        reader = csv.DictReader(f, delimiter=delimiter)

        if reader.fieldnames is None:
            return entries

        # Build header mapping
        header_map = {}
        for header in reader.fieldnames:
            standard = _match_header(header)
            if standard:
                header_map[header] = standard

        for line_num, row in enumerate(reader, start=2):
            parsed = parse_firewall_line(row, header_map)
            if parsed:
                parsed["line_number"] = line_num
                parsed["source_file"] = filepath
                entries.append(parsed)

    return entries
