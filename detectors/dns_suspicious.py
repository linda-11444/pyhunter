import math
from collections import Counter


def shannon_entropy(value):

    if not value:
        return 0.0

    counts = Counter(value)
    length = len(value)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def detect_suspicious_dns(events, rule):

    if not rule.get("enabled", True):
        return []

    entropy_threshold = rule["entropy_threshold"]
    min_length = rule["min_length"]

    alerts = []

    for event in events:

        if event.get("event_type") != "dns":
            continue

        domain = event["domain"].lower()

        label = domain.split(".")[0]

        entropy = shannon_entropy(label)

        if (
            len(label) >= min_length
            and entropy >= entropy_threshold
        ):

            alert = {
                "rule_id": rule["id"],
                "title": rule["title"],
                "severity": rule["severity"],
                "mitre_attack": rule["mitre_attack"],
                "src_ip": event["src_ip"],
                "dst_ip": event["dst_ip"],
                "timestamp": event["timestamp"],
                "domain": domain,
                "entropy": round(entropy, 4),
                "label_length": len(label),
                "description": (
                    f"Suspicious DNS query with "
                    f"entropy {entropy:.2f}"
                ),
                "evidence": [event]
            }

            alerts.append(alert)

    return alerts