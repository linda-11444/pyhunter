import re
from datetime import datetime, timezone


def parse_auth(file_path, year=2026):
    events = []

    pattern = re.compile(
        r"(?P<date>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
        r".*sshd\[\d+\]: "
        r"(?P<status>Failed|Accepted) password for "
        r"(?:invalid user )?(?P<user>\S+) from "
        r"(?P<ip>\S+) port (?P<port>\d+)"
    )

    with open(file_path, "r", encoding="utf-8") as file:

        for index, line in enumerate(file, start=1):

            match = pattern.search(line)

            if not match:
                continue

            timestamp = datetime.strptime(
                f"{year} {match.group('date')}",
                "%Y %b %d %H:%M:%S"
            ).replace(tzinfo=timezone.utc)

            event = {
                "timestamp": timestamp.timestamp(),
                "event_type": "authentication",
                "source": "auth.log",
                "protocol": "SSH",
                "src_ip": match.group("ip"),
                "username": match.group("user"),
                "status": match.group("status").lower(),
                "src_port": int(match.group("port")),
                "line_number": index,
                "raw_log": line.strip()
            }

            events.append(event)

    return events