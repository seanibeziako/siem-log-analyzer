#!/usr/bin/env python3
"""
SIEM Log Analyzer - A command-line tool that parses and correlates security logs
from multiple sources and flags suspicious patterns.

Author: Sean Ibeziako
"""

import argparse
import os
import sys

from parsers.syslog_parser import parse_syslog_file
from parsers.windows_event_parser import parse_windows_event_file
from parsers.firewall_parser import parse_firewall_file
from detectors.brute_force import detect_brute_force
from detectors.privilege_escalation import detect_privilege_escalation
from detectors.port_scan import detect_port_scan
from detectors.after_hours import detect_after_hours_access
from utils.formatter import (
    print_banner, print_section_header, print_alerts, print_summary,
)


def detect_log_type(filepath):
    ext = os.path.splitext(filepath)[1].lower()
    if ext in ('.xml',):
        return 'windows_event'
    elif ext in ('.csv', '.tsv'):
        return 'firewall'
    elif ext in ('.log', '.txt', ''):
        try:
            with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
                first_line = f.readline()
                if first_line.strip().startswith('<?xml') or '<Event' in first_line:
                    return 'windows_event'
                elif ',' in first_line and ('src_ip' in first_line.lower() or 'timestamp' in first_line.lower()):
                    return 'firewall'
        except (IOError, OSError):
            pass
        return 'syslog'
    else:
        return 'syslog'


def parse_log_file(filepath, log_type=None):
    if log_type is None:
        log_type = detect_log_type(filepath)
    parsers = {
        'syslog': parse_syslog_file,
        'windows_event': parse_windows_event_file,
        'firewall': parse_firewall_file,
    }
    parser_func = parsers.get(log_type)
    if parser_func is None:
        print(f'  [!] Unknown log type: {log_type} for file {filepath}')
        return []
    try:
        entries = parser_func(filepath)
        print(f'  [+] Parsed {len(entries)} entries from {filepath} ({log_type})')
        return entries
    except Exception as e:
        print(f'  [!] Error parsing {filepath}: {e}')
        return []


def run_detectors(all_entries):
    all_alerts = []
    print_section_header('Running Detection Rules')

    print('  [*] Checking for brute-force attacks...')
    bf = detect_brute_force(all_entries)
    all_alerts.extend(bf)
    print(f'      Found {len(bf)} alert(s)')

    print('  [*] Checking for privilege escalation...')
    pe = detect_privilege_escalation(all_entries)
    all_alerts.extend(pe)
    print(f'      Found {len(pe)} alert(s)')

    print('  [*] Checking for port scanning activity...')
    ps = detect_port_scan(all_entries)
    all_alerts.extend(ps)
    print(f'      Found {len(ps)} alert(s)')

    print('  [*] Checking for after-hours access...')
    ah = detect_after_hours_access(all_entries)
    all_alerts.extend(ah)
    print(f'      Found {len(ah)} alert(s)')

    return all_alerts


def get_demo_files():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    sample_dir = os.path.join(script_dir, 'sample_logs')
    demo_files = []
    if os.path.isdir(sample_dir):
        for fn in sorted(os.listdir(sample_dir)):
            fp = os.path.join(sample_dir, fn)
            if os.path.isfile(fp):
                demo_files.append(fp)
    return demo_files


def main():
    parser = argparse.ArgumentParser(
        description='SIEM Log Analyzer - Parse and correlate security logs to detect threats.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('files', nargs='*', help='Log files to analyze')
    parser.add_argument('--demo', action='store_true', help='Run with sample logs')
    parser.add_argument('--type', choices=['syslog', 'windows_event', 'firewall'], help='Force log type')
    parser.add_argument('--brute-threshold', type=int, default=5, help='Brute-force threshold (default: 5)')
    parser.add_argument('--scan-threshold', type=int, default=10, help='Port scan threshold (default: 10)')
    parser.add_argument('--business-start', type=int, default=7, help='Business hours start (default: 7)')
    parser.add_argument('--business-end', type=int, default=19, help='Business hours end (default: 19)')
    parser.add_argument('--no-color', action='store_true', help='Disable colored output')

    args = parser.parse_args()

    if args.no_color:
        import colorama
        colorama.init(strip=True)

    print_banner()

    if args.demo:
        files = get_demo_files()
        if not files:
            print('  [!] No sample log files found in sample_logs/ directory.')
            sys.exit(1)
        print('  [*] Running in demo mode with sample log files')
    elif args.files:
        files = args.files
        for f in files:
            if not os.path.isfile(f):
                print(f'  [!] File not found: {f}')
                sys.exit(1)
    else:
        parser.print_help()
        sys.exit(0)

    print_section_header('Parsing Log Files')
    all_entries = []
    for filepath in files:
        entries = parse_log_file(filepath, args.type)
        all_entries.extend(entries)

    if not all_entries:
        print('  [!] No log entries were parsed. Check your log files.')
        sys.exit(1)

    print(f'  [+] Total entries collected: {len(all_entries)}')

    all_alerts = run_detectors(all_entries)

    print_section_header('Alerts')
    print_alerts(all_alerts)

    print_summary(all_alerts, len(all_entries), files)


if __name__ == '__main__':
    main()
