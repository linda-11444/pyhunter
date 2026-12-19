from scapy.all import PcapReader, IP, TCP, DNS


def parse_pcap(file_path):
    events = []

    with PcapReader(str(file_path)) as packets:
        for index, packet in enumerate(packets, start=1):

            if IP not in packet:
                continue

            event = {
                "timestamp": float(packet.time),
                "src_ip": packet[IP].src,
                "dst_ip": packet[IP].dst,
                "source": "pcap",
                "packet_number": index
            }

            if TCP in packet:
                event.update({
                    "event_type": "tcp",
                    "src_port": int(packet[TCP].sport),
                    "dst_port": int(packet[TCP].dport),
                    "flags": str(packet[TCP].flags)
                })

                events.append(event)

            elif DNS in packet:
                dns = packet[DNS]

                if dns.qr == 0 and dns.qd:
                    domain = dns.qd[0].qname.decode(
                        "utf-8", errors="replace"
                    ).rstrip(".")

                    event.update({
                        "event_type": "dns",
                        "domain": domain
                    })

                    events.append(event)

    return events