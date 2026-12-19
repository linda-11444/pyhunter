from pathlib import Path
from datetime import datetime, timedelta, timezone
import xml.etree.ElementTree as ET


NS = "http://schemas.microsoft.com/win/2004/08/events/event"

ET.register_namespace("", NS)

root = ET.Element(f"{{{NS}}}Events")

base = datetime(
    2026, 11, 29, 10, 2, 0,
    tzinfo=timezone.utc
)


def add_event(index, event_id, ip, username, seconds):

    event = ET.SubElement(root, f"{{{NS}}}Event")

    system = ET.SubElement(event, f"{{{NS}}}System")

    ET.SubElement(
        system, f"{{{NS}}}EventID"
    ).text = str(event_id)

    ET.SubElement(
        system, f"{{{NS}}}EventRecordID"
    ).text = str(index)

    ET.SubElement(
        system,
        f"{{{NS}}}TimeCreated",
        SystemTime=(
            base + timedelta(seconds=seconds)
        ).isoformat()
    )

    data = ET.SubElement(
        event, f"{{{NS}}}EventData"
    )

    fields = {
        "LogonType": "10",
        "IpAddress": ip,
        "TargetUserName": username
    }

    for name, value in fields.items():

        ET.SubElement(
            data,
            f"{{{NS}}}Data",
            Name=name
        ).text = value


# Normal authentication
add_event(1, 4624, "192.0.2.10", "user", 0)
add_event(2, 4625, "192.0.2.10", "user", 5)


# Synthetic RDP brute force events
for i in range(12):

    add_event(
        i + 3,
        4625,
        "192.0.2.103",
        "Administrator",
        10 + i * 2
    )


output = Path(__file__).parent / "data" / "rdp_events.xml"

ET.ElementTree(root).write(
    output,
    encoding="utf-8",
    xml_declaration=True
)

print("[OK] Synthetic Windows events generated")
print("[OK] Total events: 14")
print("[OK] RDP brute force failures: 12")
print("[OK] No real RDP connection performed")