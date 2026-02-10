"""
Output Formatter
----------------
Provides colored terminal output for SIEM alerts using severity-based
color coding. Generates formatted alert tables and summary statistics.
"""

from colorama import Fore, Style, init
from tabulate import tabulate
from datetime import datetime

# Initialize colorama for cross-platform color support
init(autoreset=True)

# Color mapping for severity levels
SEVERITY_COLORS = {
    "CRITICAL": Fore.RED + Style.BRIGHT,
    "HIGH": Fore.RED,
    "MEDIUM": Fore.YELLOW,
    "LOW": Fore.CYAN,
    "INFO": Fore.GREEN,
}

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


def colorize(text: str, severity: str) -> str:
    """Apply color to text based on severity level."""
    color = SEVERITY_COLORS.get(severity, "")
    return f"{color}{text}{Style.RESET_ALL}"


def print_banner():
    """Print the application banner."""
    banner = r"""
  ____  ___ _____ __  __   _                      _                _
 / ___|/ _ \_   _|  \/  | | |    ___   __ _      / \   _ __   __ _| |_   _ _______ _ __
 \___ \ | | || | | |\/| | | |   / _ \ / _` |    / _ \ | '_ \ / _` | | | | |_  / _ \ '__|
  ___) | |_| || | | |  | | | |__| (_) | (_| |   / ___ \| | | | (_| | | |_| |/ /  __/ |
 |____/ \___/ |_| |_|  |_| |_____\___/ \__, |  /_/   \_\_| |_|\__,_|_|\__, /___\___|_|
                                        |___/                          |___/
    """
    print(Fore.CYAN + Style.BRIGHT + banner + Style.RESET_ALL)
    print(
        Fore.WHITE + Style.BRIGHT
        + "  SIEM Log Analyzer - Threat Detection & Log Correlation Tool"
        + Style.RESET_ALL
    )
    print(Fore.WHITE + "  " + "=" * 60 + Style.RESET_ALL)
    print()


def print_section_header(title: str):
    """Print a formatted section header."""
    print()
    print(Fore.WHITE + Style.BRIGHT + f"[*] {title}" + Style.RESET_ALL)
    print(Fore.WHITE + "-" * (len(title) + 4) + Style.RESET_ALL)


def print_alert(alert: dict):
    """
    Print a single alert with color-coded severity.

    Args:
        alert: An alert dictionary from a detector module.
    """
    severity = alert.get("severity", "INFO")
    color = SEVERITY_COLORS.get(severity, "")

    severity_badge = colorize(f"[{severity}]", severity)

    print(f"  {severity_badge} {color}{alert.get('rule', 'Unknown Rule')}{Style.RESET_ALL}")
    print(f"    Source:      {alert.get('source', 'N/A')}")
    print(f"    Description: {alert.get('description', 'No description')}")

    if alert.get("timestamp"):
        ts = alert["timestamp"]
        if isinstance(ts, datetime):
            ts = ts.strftime("%Y-%m-%d %H:%M:%S")
        print(f"    Time:        {ts}")
    elif alert.get("first_seen"):
        first = alert["first_seen"]
        last = alert.get("last_seen", first)
        if isinstance(first, datetime):
            first = first.strftime("%Y-%m-%d %H:%M:%S")
        if isinstance(last, datetime):
            last = last.strftime("%Y-%m-%d %H:%M:%S")
        print(f"    Time Range:  {first} --> {last}")

    print()


def print_alerts(alerts: list):
    """
    Print all alerts sorted by severity.

    Args:
        alerts: A list of alert dictionaries.
    """
    if not alerts:
        print(Fore.GREEN + "  [+] No threats detected." + Style.RESET_ALL)
        return

    # Sort by severity
    sorted_alerts = sorted(
        alerts, key=lambda a: SEVERITY_ORDER.get(a.get("severity", "INFO"), 99)
    )

    for alert in sorted_alerts:
        print_alert(alert)


def print_summary(alerts: list, total_entries: int, files_processed: list):
    """
    Print a summary table of the analysis results.

    Args:
        alerts: All generated alerts.
        total_entries: Total number of log entries processed.
        files_processed: List of log files that were analyzed.
    """
    print_section_header("Analysis Summary")

    # Count alerts by severity
    severity_counts = {}
    for alert in alerts:
        sev = alert.get("severity", "INFO")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    # Count alerts by rule
    rule_counts = {}
    for alert in alerts:
        rule = alert.get("rule", "Unknown")
        rule_counts[rule] = rule_counts.get(rule, 0) + 1

    # General stats
    stats_data = [
        ["Log files processed", len(files_processed)],
        ["Total log entries parsed", total_entries],
        ["Total alerts generated", len(alerts)],
    ]

    print()
    print(tabulate(stats_data, headers=["Metric", "Value"], tablefmt="grid"))

    # Severity breakdown
    if severity_counts:
        print()
        sev_data = []
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            if sev in severity_counts:
                colored_sev = colorize(sev, sev)
                sev_data.append([colored_sev, severity_counts[sev]])

        print(
            tabulate(
                sev_data,
                headers=["Severity", "Count"],
                tablefmt="grid",
            )
        )

    # Rule breakdown
    if rule_counts:
        print()
        rule_data = [[rule, count] for rule, count in sorted(rule_counts.items())]
        print(
            tabulate(
                rule_data,
                headers=["Detection Rule", "Alerts"],
                tablefmt="grid",
            )
        )

    # Files processed
    print()
    print(Fore.WHITE + "  Files analyzed:" + Style.RESET_ALL)
    for fp in files_processed:
        print(f"    - {fp}")
    print()
