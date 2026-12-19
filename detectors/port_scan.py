from collections import defaultdict


def detect_port_scan(events, rule):

    if not rule.get("enabled", True):
        return []

    threshold = rule["threshold"]
    time_window = rule["time_window"]

    groups = defaultdict(list)
    alerts = []

    # Group TCP SYN events by source and destination
    for event in events:

        if event.get("event_type") != "tcp":
            continue

        if event.get("flags") != "S":
            continue

        key = (
            event["src_ip"],
            event["dst_ip"]
        )

        groups[key].append(event)

    # Analyse each source/destination pair
    for (src_ip, dst_ip), packets in groups.items():

        packets.sort(key=lambda e: e["timestamp"])

        left = 0
        port_counts = defaultdict(int)
        best_window = []

        # Sliding time window
        for right, packet in enumerate(packets):

            port_counts[packet["dst_port"]] += 1

            while (
                packet["timestamp"]
                - packets[left]["timestamp"]
                > time_window
            ):

                old_port = packets[left]["dst_port"]
                port_counts[old_port] -= 1

                if port_counts[old_port] == 0:
                    del port_counts[old_port]

                left += 1

            if len(port_counts) >= threshold:

                candidate = packets[left:right + 1]

                if len(set(
                    e["dst_port"] for e in candidate
                )) > len(set(
                    e["dst_port"] for e in best_window
                )):
                    best_window = candidate

        if best_window:

            ports = sorted(set(
                e["dst_port"] for e in best_window
            ))

            alert = {
                "rule_id": rule["id"],
                "title": rule["title"],
                "severity": rule["severity"],
                "mitre_attack": rule["mitre_attack"],
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "timestamp": best_window[0]["timestamp"],
                "end_timestamp": best_window[-1]["timestamp"],
                "distinct_ports": len(ports),
                "ports": ports,
                "description": (
                    f"{len(ports)} distinct ports "
                    f"contacted within {time_window} seconds"
                ),
                "evidence": best_window
            }

            alerts.append(alert)

    return alerts