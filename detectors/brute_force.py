from collections import defaultdict


def rule_sources(rule):
    """Une règle peut viser une source (str) ou plusieurs (liste)."""

    source = rule["source"]

    return source if isinstance(source, list) else [source]


def find_brute_force_windows(events, sources, threshold, time_window):
    """
    Retourne {(src_ip, protocol): plus grande fenêtre d'échecs}
    pour chaque couple dépassant le seuil dans la fenêtre glissante.
    """

    groups = defaultdict(list)

    # Select failed authentication events
    for event in events:

        if event.get("event_type") != "authentication":
            continue

        if event.get("status") != "failed":
            continue

        if event.get("source") not in sources:
            continue

        key = (
            event["src_ip"],
            event["protocol"]
        )

        groups[key].append(event)

    windows = {}

    # Analyse authentication failures
    for key, failures in groups.items():

        failures.sort(key=lambda e: e["timestamp"])

        left = 0
        best_window = []

        # Sliding time window
        for right, event in enumerate(failures):

            while (
                event["timestamp"]
                - failures[left]["timestamp"]
                > time_window
            ):
                left += 1

            count = right - left + 1

            if count >= threshold:

                candidate = failures[left:right + 1]

                if len(candidate) > len(best_window):
                    best_window = candidate

        if best_window:
            windows[key] = best_window

    return windows


def detect_brute_force(events, rule):

    if not rule.get("enabled", True):
        return []

    time_window = rule["time_window"]

    windows = find_brute_force_windows(
        events,
        rule_sources(rule),
        rule["threshold"],
        time_window
    )

    alerts = []

    for (src_ip, protocol), best_window in windows.items():

        usernames = sorted(set(
            e["username"] for e in best_window
        ))

        alert = {
            "rule_id": rule["id"],
            "title": rule["title"],
            "severity": rule["severity"],
            "mitre_attack": rule["mitre_attack"],
            "src_ip": src_ip,
            "protocol": protocol,
            "timestamp": best_window[0]["timestamp"],
            "end_timestamp": best_window[-1]["timestamp"],
            "failed_attempts": len(best_window),
            "usernames": usernames,
            "description": (
                f"{len(best_window)} failed "
                f"{protocol} authentication attempts "
                f"within {time_window} seconds"
            ),
            "evidence": best_window
        }

        alerts.append(alert)

    return alerts


def detect_brute_force_success(events, rule):
    """
    Brute force suivi d'une connexion réussie depuis la même IP :
    signe probable d'un compte compromis (T1110 puis T1078).
    """

    if not rule.get("enabled", True):
        return []

    sources = rule_sources(rule)
    success_window = rule.get("success_window", 300)

    windows = find_brute_force_windows(
        events,
        sources,
        rule["threshold"],
        rule["time_window"]
    )

    successes = sorted(
        (
            e for e in events
            if e.get("event_type") == "authentication"
            and e.get("status") == "accepted"
            and e.get("source") in sources
        ),
        key=lambda e: e["timestamp"]
    )

    alerts = []

    for (src_ip, protocol), failures in windows.items():

        start = failures[0]["timestamp"]
        end = failures[-1]["timestamp"]

        success = next(
            (
                e for e in successes
                if e["src_ip"] == src_ip
                and e["protocol"] == protocol
                and start <= e["timestamp"] <= end + success_window
            ),
            None
        )

        if success is None:
            continue

        delay = success["timestamp"] - end

        alert = {
            "rule_id": rule["id"],
            "title": rule["title"],
            "severity": rule["severity"],
            "mitre_attack": rule["mitre_attack"],
            "src_ip": src_ip,
            "protocol": protocol,
            "timestamp": start,
            "end_timestamp": success["timestamp"],
            "failed_attempts": len(failures),
            "compromised_account": success["username"],
            "description": (
                f"{len(failures)} failed {protocol} attempts "
                f"then successful login as "
                f"'{success['username']}' "
                f"{max(delay, 0):.0f} s later "
                f"(possible compromised account)"
            ),
            "evidence": failures + [success]
        }

        alerts.append(alert)

    return alerts
