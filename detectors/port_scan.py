"""
Port Scan Detector
------------------
Detects potential port scanning activity by identifying a single source IP
connecting to an unusual number of distinct destination ports within a
configurable time window.
"""

from collections import defaultdict
from datetime import timedelta


DEFAULT_PORT_THRESHOLD = 10        # Minimum unique ports to trigger alert
DEFAULT_TIME_WINDOW_MINUTES = 5    # Time window in minutes


def detect_port_scan(
    log_entries: list,
    threshold: int = DEFAULT_PORT_THRESHOLD,
    window_minutes: int = DEFAULT_TIME_WINDOW_MINUTES,
) -> list:
    """
    Analyze firewall log entries for port scanning behavior.

    A port scan is identified when a single source IP contacts more than
    the threshold number of unique destination ports in the given time window.

    Args:
        log_entries: List of parsed log entry dictionaries.
        threshold: Minimum unique destination ports to flag as scan.
        window_minutes: Time window in minutes.

    Returns:
        A list of alert dictionaries for detected port scans.
    """
    alerts = []

    # Group firewall entries by source IP
    src_connections = defaultdict(list)

    for entry in log_entries:
        if entry.get("source_type") != "firewall":
            continue

        src_ip = entry.get("src_ip", "")
        dst_port = entry.get("dst_port", "")

        if src_ip and dst_port:
            src_connections[src_ip].append(entry)

    window = timedelta(minutes=window_minutes)

    for src_ip, connections in src_connections.items():
        # Sort by timestamp
        connections.sort(key=lambda x: x.get("timestamp") or 0)

        # Sliding window to count unique ports
        for i in range(len(connections)):
            start_time = connections[i].get("timestamp")
            if not start_time:
                continue

            end_time = start_time + window

            # Collect unique destination ports within window
            unique_ports = set()
            window_entries = []

            for conn in connections[i:]:
                conn_time = conn.get("timestamp")
                if not conn_time or conn_time > end_time:
                    break
                unique_ports.add(conn.get("dst_port", ""))
                window_entries.append(conn)

            if len(unique_ports) >= threshold:
                # Determine if ports are sequential (more suspicious)
                try:
                    port_numbers = sorted(int(p) for p in unique_ports if p.isdigit())
                    sequential = all(
                        port_numbers[j + 1] - port_numbers[j] <= 2
                        for j in range(len(port_numbers) - 1)
                    )
                except (ValueError, IndexError):
                    sequential = False

                severity = "CRITICAL" if sequential else "HIGH"

                scan_type = "sequential port scan" if sequential else "distributed port scan"

                alerts.append({
                    "rule": "Port Scan Detected",
                    "severity": severity,
                    "source": src_ip,
                    "unique_ports": len(unique_ports),
                    "ports": sorted(unique_ports),
                    "first_seen": start_time,
                    "last_seen": window_entries[-1].get("timestamp"),
                    "description": (
                        f"{scan_type.capitalize()} from {src_ip} - "
                        f"{len(unique_ports)} unique ports targeted in "
                        f"{window_minutes} minutes"
                    ),
                    "entries": window_entries,
                })
                break  # One alert per source IP

    return alerts
