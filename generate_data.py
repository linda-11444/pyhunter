from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, wrpcap
from pathlib import Path
from datetime import datetime, timedelta, timezone

DATA = Path(__file__).resolve().parent / "data"
DATA.mkdir(exist_ok=True)

# Adresses MAC fictives : sans elles, Scapy écrirait celles de la machine
ETHER = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")

packets = []
base = datetime(2026, 11, 29, 10, 0, 0, tzinfo=timezone.utc)


def add_packet(packet, seconds):
    packet.time = base.timestamp() + seconds
    packets.append(packet)


# 1. Normal traffic
for i in range(5):
    packet = ETHER / IP(
        src="192.0.2.10",
        dst="192.0.2.20"
    ) / TCP(dport=443, flags="S")

    add_packet(packet, i)


# 2. Synthetic port scan
for i, port in enumerate(range(20, 50)):
    packet = ETHER / IP(
        src="192.0.2.100",
        dst="192.0.2.20"
    ) / TCP(dport=port, flags="S")

    add_packet(packet, 10 + i * 0.2)


# 3. Normal DNS
packet = ETHER / IP(
    src="192.0.2.10",
    dst="192.0.2.53"
) / UDP(dport=53) / DNS(
    rd=1,
    qd=DNSQR(qname="www.example.com")
)

add_packet(packet, 30)


# 4. Suspicious DNS
domains = [
    "x7k9m2q8v4z1p6r3t5.example.test",
    "a8f3j9w2n6c4b7y5u1.example.test",
    "q4v8z2m9k6p1x7r3n5.example.test"
]

for i, domain in enumerate(domains):
    packet = ETHER / IP(
        src="192.0.2.101",
        dst="192.0.2.53"
    ) / UDP(dport=53) / DNS(
        rd=1,
        qd=DNSQR(qname=domain)
    )

    add_packet(packet, 40 + i)


# Save PCAP
wrpcap(str(DATA / "traffic.pcap"), packets)


# 5. Authentication logs
logs = [
    "Nov 29 10:00:00 lab-server sshd[1000]: "
    "Accepted password for user from 192.0.2.10 "
    "port 50000 ssh2",

    "Nov 29 10:00:05 lab-server sshd[1001]: "
    "Failed password for user from 192.0.2.10 "
    "port 50001 ssh2"
]


# Synthetic brute force
for i in range(15):
    timestamp = (base + timedelta(seconds=60 + i * 2))
    timestamp = timestamp.strftime("%b %d %H:%M:%S")

    logs.append(
        f"{timestamp} lab-server sshd[{2000+i}]: "
        f"Failed password for admin from 192.0.2.102 "
        f"port {51000+i} ssh2"
    )


# Compromission : l'attaquant finit par trouver le mot de passe
success_time = (base + timedelta(seconds=95)).strftime("%b %d %H:%M:%S")

logs.append(
    f"{success_time} lab-server sshd[2100]: "
    f"Accepted password for admin from 192.0.2.102 "
    f"port 51100 ssh2"
)


# Save auth.log
(DATA / "auth.log").write_text(
    "\n".join(logs) + "\n",
    encoding="utf-8"
)


print("[OK] Synthetic PCAP generated")
print(f"[OK] Network packets: {len(packets)}")
print("[OK] Authentication log generated")
print(f"[OK] Authentication events: {len(logs)}")
print("[OK] Port Scan scenario: 30 ports")
print("[OK] Brute Force scenario: 15 failures")
print("[OK] Compromise scenario: successful login after brute force")
print("[OK] Suspicious DNS scenario: 3 queries")
print("[OK] No real network traffic transmitted")