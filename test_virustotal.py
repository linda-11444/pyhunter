import os
from getpass import getpass
from tempfile import TemporaryDirectory
from pathlib import Path

from enrichment import VirusTotalClient


os.environ["VT_API_KEY"] = getpass(
    "Enter VirusTotal API key: "
).strip()

with TemporaryDirectory() as directory:

    cache_file = Path(directory) / "vt_test.json"

    client = VirusTotalClient(
        cache_file=cache_file,
        offline_mode=False,
        timeout=15
    )

    print("\n[+] Testing VirusTotal API")

    result = client.lookup("8.8.8.8", "ip")

    for key, value in result.items():
        print(f"{key}: {value}")

    if result.get("status") == "success":

        print("\n[OK] VirusTotal API working")

        offline_client = VirusTotalClient(
            cache_file=cache_file,
            offline_mode=True
        )

        cached = offline_client.lookup(
            "8.8.8.8", "ip"
        )

        print("\n[+] Testing local cache")
        print("Status:", cached.get("status"))
        print("Source:", cached.get("lookup_source"))
        print("Origin:", cached.get("origin"))

    else:

        print("\n[ERROR] API test failed")

os.environ.pop("VT_API_KEY", None)