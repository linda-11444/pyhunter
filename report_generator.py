import json
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

from jinja2 import Environment, FileSystemLoader, select_autoescape


BASE = Path(__file__).resolve().parent

SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def format_time(timestamp):

    return datetime.fromtimestamp(
        timestamp, tz=timezone.utc
    ).isoformat()


def build_timeline(alerts):
    """Chronologie de l'incident : une ligne par alerte, dans l'ordre."""

    timeline = []

    for alert in sorted(alerts, key=lambda a: a["timestamp"]):

        end = alert.get("end_timestamp", alert["timestamp"])

        timeline.append({
            "start_utc": format_time(alert["timestamp"]),
            "end_utc": format_time(end),
            "duration_s": round(end - alert["timestamp"], 1),
            "rule_id": alert["rule_id"],
            "title": alert["title"],
            "src_ip": alert["src_ip"],
            "kill_chain": alert.get("kill_chain", "N/A"),
            "observation": alert["description"]
        })

    return timeline


def build_response_plan(alerts):
    """Procédure de réponse (NIST) : une entrée par règle déclenchée."""

    plan = {}

    for alert in alerts:

        rule_id = alert["rule_id"]

        if rule_id in plan or not alert.get("response"):
            continue

        plan[rule_id] = {
            "rule_id": rule_id,
            "title": alert["title"],
            "severity": alert["severity"],
            "sources": sorted({
                a["src_ip"] for a in alerts
                if a["rule_id"] == rule_id
            }),
            **{
                phase: alert["response"].get(phase, [])
                for phase in ("containment", "eradication", "recovery")
            }
        }

    order = {level: i for i, level in enumerate(SEVERITY_ORDER)}

    return sorted(
        plan.values(),
        key=lambda p: order.get(p["severity"], 99)
    )


def generate_reports(events, alerts, config):

    severity = Counter(
        alert["severity"] for alert in alerts
    )

    attack_counts = Counter(
        alert["title"] for alert in alerts
    )

    report = {
        "project": "PyHunter",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "environment": "Laboratory",

        "summary": {
            "total_events": len(events),
            "total_alerts": len(alerts),
            **{level: severity[level] for level in SEVERITY_ORDER}
        },

        "attack_counts": dict(attack_counts),

        "cti_mode": (
            "OFFLINE"
            if config["threat_intelligence"]["offline_mode"]
            else "ONLINE"
        ),

        "timeline": build_timeline(alerts),

        "response_plan": build_response_plan(alerts),

        "alerts": [
            {
                **alert,
                "datetime_utc": format_time(
                    alert["timestamp"]
                )
            }
            for alert in alerts
        ]
    }

    # JSON report

    json_path = BASE / config["output"]["json"]

    json_path.parent.mkdir(
        parents=True, exist_ok=True
    )

    json_path.write_text(
        json.dumps(
            report,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    # HTML report

    environment = Environment(
        loader=FileSystemLoader(BASE / "templates"),
        autoescape=select_autoescape(["html"])
    )

    template = environment.get_template(
        "report.html"
    )

    html_content = template.render(
        report=report
    )

    html_path = BASE / config["output"]["html"]

    html_path.parent.mkdir(
        parents=True, exist_ok=True
    )

    html_path.write_text(
        html_content,
        encoding="utf-8"
    )

    print("\n[+] Report generation")
    print(f"[OK] JSON: {json_path}")
    print(f"[OK] HTML: {html_path}")

    return report
