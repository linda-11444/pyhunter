from pathlib import Path
import json
import pytest
import yaml

from parsers.pcap_parser import parse_pcap
from parsers.auth_parser import parse_auth
from parsers.evtx_parser import parse_evtx

from detectors.port_scan import detect_port_scan
from detectors.brute_force import (
    detect_brute_force,
    detect_brute_force_success
)
from detectors.dns_suspicious import (
    detect_suspicious_dns,
    shannon_entropy
)

from enrichment import VirusTotalClient
import enrichment
import main as pyhunter


BASE = Path(__file__).resolve().parents[1]


@pytest.fixture
def rules():
    with open(
        BASE / "rules/detection_rules.yaml",
        encoding="utf-8"
    ) as file:

        return {
            rule["id"]: rule
            for rule in yaml.safe_load(file)["rules"]
        }


@pytest.fixture
def network_events():
    return parse_pcap(BASE / "data/traffic.pcap")


@pytest.fixture
def auth_events():
    return parse_auth(BASE / "data/auth.log")


@pytest.fixture
def rdp_events():
    return parse_evtx(BASE / "data/rdp_events.xml")


# TEST 1 - PCAP parser

def test_pcap_parser(network_events):

    assert len(network_events) == 39


# TEST 2 - SSH parser

def test_auth_parser(auth_events):

    assert len(auth_events) == 18

    assert sum(
        e["status"] == "failed"
        for e in auth_events
    ) == 16


# TEST 3 - Windows XML parser

def test_rdp_parser(rdp_events):

    assert len(rdp_events) == 14


# TEST 4 - Port Scan

def test_port_scan(network_events, rules):

    alerts = detect_port_scan(
        network_events,
        rules["PS-001"]
    )

    assert len(alerts) == 1
    assert alerts[0]["src_ip"] == "192.0.2.100"
    assert alerts[0]["distinct_ports"] == 30


# TEST 5 - Normal network traffic

def test_normal_traffic(network_events, rules):

    normal = [
        e for e in network_events
        if e["src_ip"] == "192.0.2.10"
    ]

    assert detect_port_scan(
        normal, rules["PS-001"]
    ) == []

    assert detect_suspicious_dns(
        normal, rules["DNS-001"]
    ) == []


# TEST 6 - SSH brute force

def test_ssh_brute_force(auth_events, rules):

    alerts = detect_brute_force(
        auth_events,
        rules["BF-001"]
    )

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 15
    assert alerts[0]["src_ip"] == "192.0.2.102"


# TEST 7 - RDP brute force

def test_rdp_brute_force(rdp_events, rules):

    alerts = detect_brute_force(
        rdp_events,
        rules["BF-002"]
    )

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 12
    assert alerts[0]["src_ip"] == "192.0.2.103"


# TEST 8 - Suspicious DNS

def test_suspicious_dns(network_events, rules):

    alerts = detect_suspicious_dns(
        network_events,
        rules["DNS-001"]
    )

    assert len(alerts) == 3

    assert all(
        a["entropy"] >= 3.5
        for a in alerts
    )


# TEST 9 - Shannon entropy

def test_entropy():

    assert shannon_entropy("aaaa") == 0

    assert shannon_entropy(
        "x7k9m2q8v4z1p6r3t5"
    ) > 3.5


# TEST 10 - Disabled rule

def test_disabled_rule(network_events, rules):

    rule = {
        **rules["PS-001"],
        "enabled": False
    }

    assert detect_port_scan(
        network_events, rule
    ) == []


# TEST 11 - Local cache

def test_virustotal_cache():

    client = VirusTotalClient(
        cache_file=BASE / "data/cti_demo.json",
        offline_mode=True
    )

    result = client.lookup(
        "192.0.2.100", "ip"
    )

    assert result["status"] == "success"
    assert result["lookup_source"] == "cache"
    assert result["origin"] == "simulation"


# TEST 12 - Offline mode

def test_offline_mode(tmp_path):

    client = VirusTotalClient(
        cache_file=tmp_path / "empty.json",
        offline_mode=True
    )

    result = client.lookup(
        "192.0.2.102", "ip"
    )

    assert result["status"] == "not_available"
    assert result["lookup_source"] == "offline"


@pytest.fixture
def report(tmp_path):
    """Exécute le pipeline complet dans un dossier temporaire."""

    config = pyhunter.load_yaml(BASE / "config.yaml")
    config["output"] = {
        "json": str(tmp_path / "report.json"),
        "html": str(tmp_path / "report.html")
    }
    config["threat_intelligence"]["cache_file"] = str(
        BASE / "data/cti_demo.json"
    )
    config["threat_intelligence"]["offline_mode"] = True

    pyhunter.analyze(config, verbose=False)

    return tmp_path


# TEST 13 - JSON report

def test_json_report(report):

    data = json.loads(
        (report / "report.json").read_text(encoding="utf-8")
    )

    assert data["summary"]["total_events"] == 71
    assert data["summary"]["total_alerts"] == 7
    assert data["summary"]["critical"] == 1
    assert data["summary"]["high"] == 3
    assert data["summary"]["medium"] == 3
    assert len(data["alerts"]) == 7


# TEST 14 - HTML report

def test_html_report(report):

    html = (report / "report.html").read_text(encoding="utf-8")

    assert "PYHUNTER" in html
    assert "Security Alerts" in html
    assert "Threat Intelligence" in html
    assert "Incident Timeline" in html
    assert "Incident Response Procedure" in html


# TEST 15 - Normal authentication

def test_normal_authentication(
    auth_events, rdp_events, rules
):

    normal = [
        e for e in auth_events + rdp_events
        if e["src_ip"] == "192.0.2.10"
    ]

    assert detect_brute_force(
        normal, rules["BF-001"]
    ) == []

    assert detect_brute_force(
        normal, rules["BF-002"]
    ) == []


# TEST 16 - Empty input

def test_empty_input(rules):

    assert detect_port_scan(
        [], rules["PS-001"]
    ) == []

    assert detect_brute_force(
        [], rules["BF-001"]
    ) == []

    assert detect_suspicious_dns(
        [], rules["DNS-001"]
    ) == []


# TEST 17 - Brute force followed by a successful login

def test_brute_force_success(auth_events, rdp_events, rules):

    alerts = detect_brute_force_success(
        auth_events + rdp_events,
        rules["BF-003"]
    )

    # SSH : l'attaquant réussit ; RDP : aucun succès -> pas d'alerte
    assert len(alerts) == 1
    assert alerts[0]["src_ip"] == "192.0.2.102"
    assert alerts[0]["protocol"] == "SSH"
    assert alerts[0]["compromised_account"] == "admin"
    assert alerts[0]["severity"] == "critical"
    assert alerts[0]["evidence"][-1]["status"] == "accepted"


# TEST 18 - Success too late is not correlated

def test_brute_force_success_window(auth_events, rules):

    rule = {**rules["BF-003"], "success_window": 1}

    assert detect_brute_force_success(auth_events, rule) == []


# TEST 19 - Timeline and response procedure

def test_timeline_and_response(report):

    data = json.loads(
        (report / "report.json").read_text(encoding="utf-8")
    )

    starts = [step["start_utc"] for step in data["timeline"]]

    assert len(data["timeline"]) == 7
    assert starts == sorted(starts)
    assert data["timeline"][0]["kill_chain"] == "Reconnaissance"

    # Le plan de réponse commence par l'alerte la plus grave
    assert data["response_plan"][0]["rule_id"] == "BF-003"
    assert all(
        item["containment"] and item["eradication"] and item["recovery"]
        for item in data["response_plan"]
    )


# TEST 20 - Command line and missing files

def test_cli_missing_file(tmp_path, capsys):

    code = pyhunter.main([
        "--pcap", str(tmp_path / "absent.pcap"),
        "--output-dir", str(tmp_path / "out")
    ])

    output = capsys.readouterr().out

    assert code == 0
    assert "fichier introuvable" in output
    assert (tmp_path / "out" / "report.json").exists()


def test_cli_missing_config(capsys):

    assert pyhunter.main(["--config", "absent.yaml"]) == 1


# TEST 21 - Unknown detector is skipped

def test_unknown_detector(network_events, capsys):

    rule = {
        "id": "X-001", "title": "Test", "source": "pcap",
        "detector": "does_not_exist"
    }

    assert pyhunter.run_detection(network_events, [rule]) == []
    assert "inconnu" in capsys.readouterr().out


# TEST 22 - VirusTotal: one API call per IOC, cached afterwards

def test_virustotal_dedup(tmp_path, monkeypatch):

    calls = []

    class FakeResponse:

        def raise_for_status(self):
            pass

        def json(self):
            return {"data": {"attributes": {
                "last_analysis_stats": {"malicious": 0, "harmless": 60}
            }}}

    def fake_get(url, headers, timeout):
        calls.append(url)
        return FakeResponse()

    monkeypatch.setattr(enrichment.requests, "get", fake_get)
    monkeypatch.setenv("VT_API_KEY", "test-key")

    client = VirusTotalClient(
        cache_file=tmp_path / "vt.json",
        offline_mode=False,
        rate_limit_seconds=0
    )

    first = client.lookup("8.8.8.8", "ip")
    second = client.lookup("8.8.8.8", "ip")

    assert first["status"] == second["status"] == "success"
    assert len(calls) == 1

    # Les adresses de laboratoire ne sont jamais envoyées à l'API
    assert client.lookup("192.0.2.100", "ip")["status"] == "laboratory_indicator"
    assert len(calls) == 1

    # Le résultat réel est réutilisable hors ligne via le cache
    offline = VirusTotalClient(cache_file=tmp_path / "vt.json")
    assert offline.lookup("8.8.8.8", "ip")["lookup_source"] == "cache"
