import json
import os
import time
import ipaddress
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import quote

import requests


class VirusTotalClient:

    def __init__(
        self,
        cache_file,
        offline_mode=True,
        timeout=10,
        rate_limit_seconds=15
    ):

        self.cache_file = Path(cache_file)
        self.offline_mode = offline_mode
        self.timeout = timeout

        # API gratuite VirusTotal : 4 requêtes par minute
        self.rate_limit_seconds = rate_limit_seconds
        self.last_api_call = None
        self.api_calls = 0

        # Résultats déjà obtenus pendant cette exécution
        self.session = {}

        self.api_key = os.getenv(
            "VT_API_KEY", ""
        )

        self.cache = self.load_cache()


    def load_cache(self):

        if self.cache_file.exists():

            with open(
                self.cache_file,
                "r",
                encoding="utf-8-sig"
            ) as file:
                return json.load(file)

        return {}


    def save_cache(self):

        self.cache_file.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        with open(
            self.cache_file,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                self.cache,
                file,
                indent=4,
                ensure_ascii=False
            )


    def lookup(self, indicator, indicator_type):

        key = f"{indicator_type}:{indicator}"

        # 0. Un IOC n'est consulté qu'une fois par exécution
        if key not in self.session:
            self.session[key] = self._lookup(
                indicator, indicator_type, key
            )

        return dict(self.session[key])


    def wait_rate_limit(self):

        if self.last_api_call is not None:

            elapsed = time.monotonic() - self.last_api_call
            remaining = self.rate_limit_seconds - elapsed

            if remaining > 0:
                time.sleep(remaining)

        self.last_api_call = time.monotonic()


    def _lookup(self, indicator, indicator_type, key):

        # 1. Search local cache
        if key in self.cache:

            cached = self.cache[key]

            if (
                self.offline_mode
                or cached.get("origin") == "virustotal"
            ):

                return {
                    **cached,
                    "lookup_source": "cache"
                }

        # 2. Offline mode
        if self.offline_mode:

            return {
                "indicator": indicator,
                "type": indicator_type,
                "status": "not_available",
                "lookup_source": "offline"
            }

        # 3. Protect laboratory indicators
        if indicator_type == "ip":

            try:
                allowed = ipaddress.ip_address(
                    indicator
                ).is_global

            except ValueError:
                allowed = False

            endpoint = "ip_addresses"

        elif indicator_type == "domain":

            domain = indicator.lower().rstrip(".")

            allowed = (
                "." in domain
                and not domain.endswith(
                    (".test", ".local",
                     ".invalid", ".localhost",
                     ".example")
                )
            )

            endpoint = "domains"

        else:

            return {
                "indicator": indicator,
                "status": "unsupported_type"
            }

        if not allowed:

            return {
                "indicator": indicator,
                "status": "laboratory_indicator"
            }

        # 4. Check API key
        if not self.api_key:

            return {
                "indicator": indicator,
                "status": "missing_api_key"
            }

        # 5. VirusTotal API
        url = (
            "https://www.virustotal.com/api/v3/"
            f"{endpoint}/{quote(indicator, safe='')}"
        )

        headers = {
            "x-apikey": self.api_key,
            "accept": "application/json"
        }

        try:

            self.wait_rate_limit()
            self.api_calls += 1

            response = requests.get(
                url,
                headers=headers,
                timeout=self.timeout
            )

            response.raise_for_status()

            attributes = response.json()[
                "data"
            ]["attributes"]

            stats = attributes.get(
                "last_analysis_stats", {}
            )

            result = {
                "indicator": indicator,
                "type": indicator_type,
                "status": "success",
                "origin": "virustotal",
                "malicious": stats.get(
                    "malicious", 0
                ),
                "suspicious": stats.get(
                    "suspicious", 0
                ),
                "harmless": stats.get(
                    "harmless", 0
                ),
                "undetected": stats.get(
                    "undetected", 0
                ),
                "checked_at": datetime.now(
                    timezone.utc
                ).isoformat()
            }

            self.cache[key] = result

            self.save_cache()

            return {
                **result,
                "lookup_source": "api"
            }

        except (requests.RequestException,
                ValueError, KeyError) as error:

            return {
                "indicator": indicator,
                "status": "error",
                "error": type(error).__name__
            }


def enrich_alerts(alerts, client):

    for alert in alerts:

        indicators = [
            client.lookup(
                alert["src_ip"], "ip"
            )
        ]

        if "domain" in alert:

            indicators.append(
                client.lookup(
                    alert["domain"],
                    "domain"
                )
            )

        alert["threat_intelligence"] = indicators

    return alerts