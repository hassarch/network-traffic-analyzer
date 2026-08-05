"""Script to generate sample pcap files for testing."""

from pathlib import Path

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, wrpcap


def create_sample_pcap() -> None:
    """Create a sample pcap file with various packet types."""
    output_dir = Path(__file__).parent
    output_file = output_dir / "sample.pcap"

    packets = []

    # TCP packets (HTTP-like)
    for i in range(5):
        pkt = (
            Ether()
            / IP(src=f"192.168.1.{10+i}", dst="93.184.216.34")
            / TCP(sport=12345 + i, dport=80, flags="S")
        )
        packets.append(pkt)

    # UDP packets (DNS queries)
    for i in range(3):
        pkt = (
            Ether()
            / IP(src=f"192.168.1.{20+i}", dst="8.8.8.8")
            / UDP(sport=54321, dport=53)
            / DNS(qd=DNSQR(qname=f"example{i}.com"))
        )
        packets.append(pkt)

    # TCP packets (HTTPS-like)
    for i in range(2):
        pkt = (
            Ether()
            / IP(src=f"192.168.1.{30+i}", dst="93.184.216.34")
            / TCP(sport=23456 + i, dport=443, flags="S")
        )
        packets.append(pkt)

    wrpcap(str(output_file), packets)
    print(f"Created {output_file} with {len(packets)} packets")


if __name__ == "__main__":
    create_sample_pcap()
