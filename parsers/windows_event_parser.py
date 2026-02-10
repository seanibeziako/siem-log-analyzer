"""
Windows Event Log Parser
------------------------
Parses Windows Event Log entries exported in XML format.
Handles common security-related event IDs (4624, 4625, 4672, 4720, etc.).
"""

import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Optional


# Mapping of common Windows Security Event IDs to descriptions
EVENT_ID_DESCRIPTIONS = {
    "4624": "Successful logon",
    "4625": "Failed logon attempt",
    "4634": "Account logoff",
    "4648": "Logon using explicit credentials",
    "4672": "Special privileges assigned to new logon",
    "4720": "User account created",
    "4722": "User account enabled",
    "4724": "Password reset attempt",
    "4725": "User account disabled",
    "4728": "Member added to security-enabled global group",
    "4732": "Member added to security-enabled local group",
    "4740": "User account locked out",
    "4756": "Member added to security-enabled universal group",
    "4768": "Kerberos authentication ticket requested",
    "4769": "Kerberos service ticket requested",
    "4776": "NTLM authentication attempt",
    "7045": "New service installed",
}

# Namespace used in Windows Event Log XML exports
NS = {"ev": "http://schemas.microsoft.com/win/2004/08/events/event"}


def parse_windows_event(event_xml: str) -> Optional[dict]:
    """
    Parse a single Windows Event Log XML element.

    Args:
        event_xml: An XML string representing a single event.

    Returns:
        A dictionary with parsed event fields, or None on failure.
    """
    try:
        root = ET.fromstring(event_xml)
    except ET.ParseError:
        return None

    data = {}

    # Try with namespace first, then without
    system = root.find("ev:System", NS)
    if system is None:
        system = root.find("System")
    if system is None:
        return None

    # Extract Event ID
    event_id_elem = system.find("ev:EventID", NS)
    if event_id_elem is None:
        event_id_elem = system.find("EventID")
    data["event_id"] = event_id_elem.text if event_id_elem is not None else "Unknown"

    # Extract timestamp
    time_elem = system.find("ev:TimeCreated", NS)
    if time_elem is None:
        time_elem = system.find("TimeCreated")
    if time_elem is not None:
        systime = time_elem.get("SystemTime", "")
        try:
            # Handle ISO 8601 format from Windows
            data["timestamp"] = datetime.fromisoformat(
                systime.replace("Z", "+00:00").split(".")[0]
            )
        except ValueError:
            data["timestamp"] = None
    else:
        data["timestamp"] = None

    # Extract computer name
    comp_elem = system.find("ev:Computer", NS)
    if comp_elem is None:
        comp_elem = system.find("Computer")
    data["hostname"] = comp_elem.text if comp_elem is not None else "Unknown"

    # Extract event data fields
    event_data = root.find("ev:EventData", NS)
    if event_data is None:
        event_data = root.find("EventData")
    if event_data is not None:
        for child in event_data:
            name = child.get("Name", "")
            value = child.text or ""
            if name:
                data[name] = value

    # Add description based on Event ID
    data["description"] = EVENT_ID_DESCRIPTIONS.get(
        data["event_id"], "Unknown event"
    )
    data["source_type"] = "windows_event"

    return data


def parse_windows_event_file(filepath: str) -> list:
    """
    Parse a Windows Event Log XML export file.
    Expects a file with <Events> root containing multiple <Event> elements.

    Args:
        filepath: Path to the XML file.

    Returns:
        A list of parsed event dictionaries.
    """
    entries = []

    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    # Wrap in root element if not already wrapped
    if not content.strip().startswith("<?xml") and not content.strip().startswith("<Events"):
        content = f"<Events>{content}</Events>"

    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        # Try parsing individual Event blocks
        import re
        event_blocks = re.findall(r"<Event>.*?</Event>", content, re.DOTALL)
        for i, block in enumerate(event_blocks):
            parsed = parse_windows_event(block)
            if parsed:
                parsed["line_number"] = i + 1
                parsed["source_file"] = filepath
                entries.append(parsed)
        return entries

    for i, event_elem in enumerate(root.iter("Event")):
        event_xml = ET.tostring(event_elem, encoding="unicode")
        parsed = parse_windows_event(event_xml)
        if parsed:
            parsed["line_number"] = i + 1
            parsed["source_file"] = filepath
            entries.append(parsed)

    return entries
