from Evtx.Evtx import Evtx
from datetime import datetime
from pathlib import Path
import xml.etree.ElementTree as ET
import ipaddress


NS = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def normalize_event(root):

    event_id = root.findtext(
        "e:System/e:EventID", namespaces=NS
    )

    if event_id not in ("4624", "4625"):
        return None

    data = {
        item.get("Name"): item.text
        for item in root.findall(
            "e:EventData/e:Data", NS
        )
    }

    if data.get("LogonType") != "10":
        return None

    src_ip = data.get("IpAddress")

    try:
        src_ip = str(ipaddress.ip_address(src_ip))
    except ValueError:
        return None

    time_node = root.find(
        "e:System/e:TimeCreated", NS
    )

    if time_node is None:
        return None

    timestamp = datetime.fromisoformat(
        time_node.get("SystemTime").replace(
            "Z", "+00:00"
        )
    ).timestamp()

    return {
        "timestamp": timestamp,
        "event_type": "authentication",
        "source": "evtx",
        "protocol": "RDP",
        "src_ip": src_ip,
        "username": data.get("TargetUserName", "unknown"),
        "status": "failed" if event_id == "4625"
                  else "accepted",
        "event_id": int(event_id),
        "record_id": root.findtext(
            "e:System/e:EventRecordID",
            namespaces=NS
        ),
        "raw_log": ET.tostring(
            root, encoding="unicode"
        )
    }


def parse_evtx(file_path):

    events = []
    path = Path(file_path)

    if path.suffix.lower() == ".xml":

        root = ET.parse(path).getroot()

        for record in root.findall("e:Event", NS):

            event = normalize_event(record)

            if event:
                event["input_format"] = "xml"
                events.append(event)

    else:

        with Evtx(str(path)) as log:

            for record in log.records():

                root = ET.fromstring(record.xml())
                event = normalize_event(root)

                if event:
                    event["input_format"] = "evtx"
                    events.append(event)

    return events