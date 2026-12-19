import argparse
import os
import sys
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

import yaml

from parsers.pcap_parser import parse_pcap
from parsers.auth_parser import parse_auth
from parsers.evtx_parser import parse_evtx

from detectors.port_scan import detect_port_scan
from detectors.brute_force import (
    detect_brute_force,
    detect_brute_force_success,
    rule_sources
)
from detectors.dns_suspicious import detect_suspicious_dns

from enrichment import VirusTotalClient, enrich_alerts
from report_generator import generate_reports


BASE = Path(__file__).resolve().parent

DETECTORS = {
    "port_scan": detect_port_scan,
    "brute_force": detect_brute_force,
    "brute_force_success": detect_brute_force_success,
    "dns_suspicious": detect_suspicious_dns
}

# Source de la règle -> (clé dans config.input, lecteur)
PARSERS = {
    "pcap": ("pcap", parse_pcap),
    "auth.log": ("auth_log", parse_auth),
    "evtx": ("evtx", parse_evtx)
}

SEVERITY_ORDER = ["critical", "high", "medium", "low"]

# Métadonnées de la règle recopiées dans chaque alerte
RULE_METADATA = ("kill_chain", "response")


def load_yaml(path):

    with open(path, "r", encoding="utf-8") as file:
        return yaml.safe_load(file)


def resolve(path):
    """Chemin relatif au dossier du projet, ou absolu."""

    path = Path(path)

    return path if path.is_absolute() else BASE / path


def parse_args(argv=None):

    parser = argparse.ArgumentParser(
        prog="pyhunter",
        description=(
            "PyHunter - analyse de PCAP et de journaux "
            "d'authentification avec détection, "
            "enrichissement Threat Intelligence et rapports."
        )
    )

    parser.add_argument(
        "-c", "--config", default="config.yaml",
        help="fichier de configuration (défaut : config.yaml)"
    )
    parser.add_argument("--pcap", help="capture réseau PCAP")
    parser.add_argument("--auth-log", help="journal Linux auth.log")
    parser.add_argument(
        "--evtx", help="journal Windows EVTX ou export XML"
    )
    parser.add_argument(
        "--rules", help="fichier de règles YAML"
    )
    parser.add_argument(
        "-o", "--output-dir",
        help="dossier des rapports HTML et JSON"
    )
    parser.add_argument(
        "--online", action="store_true",
        help="interroger l'API VirusTotal (clé dans VT_API_KEY)"
    )

    return parser.parse_args(argv)


def build_config(args):

    config = load_yaml(resolve(args.config))

    cwd = Path.cwd()

    # Les chemins donnés en ligne de commande sont relatifs
    # au dossier courant de l'utilisateur.
    for option, key in (
        ("pcap", "pcap"),
        ("auth_log", "auth_log"),
        ("evtx", "evtx")
    ):
        value = getattr(args, option)

        if value:
            config["input"][key] = str(cwd / value)

    if args.rules:
        config["detection"]["rules_file"] = str(cwd / args.rules)

    if args.output_dir:
        out = cwd / args.output_dir
        config["output"]["json"] = str(out / "report.json")
        config["output"]["html"] = str(out / "report.html")

    if args.online:
        config["threat_intelligence"]["offline_mode"] = False

    return config


def load_events(config):
    """Lit chaque source ; une source absente est ignorée."""

    events = []
    counts = {}

    for source, (key, parser) in PARSERS.items():

        file_value = config["input"].get(key)

        if not file_value:
            continue

        path = resolve(file_value)

        if not path.exists():
            print(f"[WARN] {source} : fichier introuvable ({path}), source ignorée")
            continue

        try:
            parsed = parser(path)

        except Exception as error:
            print(f"[WARN] {source} : lecture impossible ({type(error).__name__}: {error})")
            continue

        counts[source] = len(parsed)
        events.extend(parsed)

    return events, counts


def run_detection(events, rules):

    alerts = []

    for rule in rules:

        if not rule.get("enabled", True):
            print(f"[--] {rule['id']} - {rule['title']} : désactivée")
            continue

        detector = DETECTORS.get(rule.get("detector"))

        if detector is None:
            print(f"[WARN] {rule['id']} : détecteur inconnu '{rule.get('detector')}', règle ignorée")
            continue

        sources = rule_sources(rule)

        source_events = [
            e for e in events
            if e["source"] in sources
        ]

        detected = detector(source_events, rule)

        for alert in detected:
            for field in RULE_METADATA:
                if field in rule:
                    alert[field] = rule[field]

        alerts.extend(detected)

        print(
            f"[OK] {rule['id']} - "
            f"{rule['title']} : "
            f"{len(detected)} alert(s)"
        )

    alerts.sort(key=lambda a: a["timestamp"])

    return alerts


def analyze(config, verbose=True):
    """Pipeline complet : ingestion, détection, enrichissement, rapports."""

    rules = load_yaml(
        resolve(config["detection"]["rules_file"])
    )["rules"]

    print("\n[+] Configuration loaded")
    print(f"Detection rules : {len(rules)}")

    # Ingestion and normalization

    events, counts = load_events(config)

    print("\n[+] Data ingestion")
    for source, count in counts.items():
        print(f"{source:<16}: {count} event(s)")
    print(f"Total events    : {len(events)}")

    if not events:
        raise SystemExit("[ERROR] Aucun événement à analyser.")

    # Detection

    print("\n[+] Running detection engine")

    alerts = run_detection(events, rules)

    # Threat Intelligence

    cti_config = config["threat_intelligence"]

    client = VirusTotalClient(
        cache_file=resolve(cti_config["cache_file"]),
        offline_mode=cti_config["offline_mode"],
        timeout=cti_config["timeout"],
        rate_limit_seconds=cti_config.get("rate_limit_seconds", 15)
    )

    mode = "OFFLINE" if cti_config["offline_mode"] else "ONLINE"

    print("\n[+] Threat Intelligence enrichment")
    print(f"Provider : {cti_config['provider']}")
    print(f"Mode     : {mode}")

    if mode == "ONLINE" and not os.getenv("VT_API_KEY"):
        print("[WARN] VT_API_KEY non définie : seules les données du cache seront utilisées")

    alerts = enrich_alerts(alerts, client)

    print(f"[OK] Enrichment completed ({len(client.session)} IOC distinct(s), {client.api_calls} appel(s) API)")

    if verbose:
        print_alerts(alerts)

    print_summary(events, alerts, mode)

    # Reports

    output = dict(config["output"])
    output["json"] = str(resolve(output["json"]))
    output["html"] = str(resolve(output["html"]))

    report = generate_reports(
        events, alerts, {**config, "output": output}
    )

    return events, alerts, report


def print_alerts(alerts):

    print("\n" + "=" * 65)
    print("                    SECURITY ALERTS")
    print("=" * 65)

    for index, alert in enumerate(alerts, start=1):

        timestamp = datetime.fromtimestamp(
            alert["timestamp"],
            tz=timezone.utc
        ).isoformat()

        print(f"\nAlert #{index}")
        print(f"Rule ID    : {alert['rule_id']}")
        print(f"Attack     : {alert['title']}")
        print(f"Severity   : {alert['severity'].upper()}")
        print(f"Source IP  : {alert['src_ip']}")
        print(f"MITRE      : {alert['mitre_attack']}")
        print(f"Kill Chain : {alert.get('kill_chain', 'N/A')}")
        print(f"Time       : {timestamp}")
        print(f"Details    : {alert['description']}")
        print(f"Evidence   : {len(alert['evidence'])} event(s)")

        for ioc in alert.get("threat_intelligence", []):

            print("Threat Intelligence:")
            print("  Indicator:", ioc.get("indicator"))
            print("  Status   :", ioc.get("status"))
            print("  Source   :", ioc.get("lookup_source", "N/A"))
            print("  Origin   :", ioc.get("origin", "N/A"))

            if ioc.get("status") == "success":

                print("  Malicious :", ioc.get("malicious", "N/A"))
                print("  Suspicious:", ioc.get("suspicious", "N/A"))

                if ioc.get("origin") == "simulation":
                    print("  WARNING: Synthetic demo result")


def print_summary(events, alerts, mode):

    severity = Counter(a["severity"] for a in alerts)

    lookups = {
        (ioc.get("indicator"), ioc.get("type")): ioc
        for alert in alerts
        for ioc in alert.get("threat_intelligence", [])
    }.values()

    print("\n" + "=" * 65)
    print("                    ANALYSIS SUMMARY")
    print("=" * 65)

    print(f"Total events  : {len(events)}")
    print(f"Total alerts  : {len(alerts)}")
    for level in SEVERITY_ORDER:
        print(f"{level.capitalize():<14}: {severity[level]}")

    print("\n[+] Threat Intelligence summary")
    print("Distinct IOC :", len(lookups))
    print("Successful   :", sum(i.get("status") == "success" for i in lookups))
    print("Unavailable  :", sum(i.get("status") == "not_available" for i in lookups))
    print("Simulated    :", sum(i.get("origin") == "simulation" for i in lookups))
    print("Mode         :", mode)


def main(argv=None):

    args = parse_args(argv)

    print("=" * 65)
    print("               PYHUNTER - CYBEROPS")
    print("          Threat Hunting and Incident Analysis")
    print("=" * 65)

    try:
        config = build_config(args)

    except FileNotFoundError as error:
        print(f"[ERROR] Fichier introuvable : {error.filename}")
        return 1

    except (yaml.YAMLError, KeyError, TypeError) as error:
        print(f"[ERROR] Configuration invalide : {error}")
        return 1

    try:
        analyze(config)

    except FileNotFoundError as error:
        print(f"[ERROR] Fichier introuvable : {error.filename}")
        return 1

    print("\n[OK] Analysis completed successfully")

    return 0


if __name__ == "__main__":
    sys.exit(main())
