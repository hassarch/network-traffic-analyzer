"""Protocol parsing: normalize raw Scapy packets into structured events.

This module is deliberately decoupled from packet *capture*: it takes a Scapy
:class:`~scapy.packet.Packet` (from a live sniff or a ``.pcap`` read) and turns
it into a flat, serializable :class:`PacketEvent`. Keeping parsing separate from
capture means the analysis and dashboard layers depend only on
:class:`PacketEvent`, and the parser can be unit-tested with hand-built packets
and no live traffic.

Supported layers:

* Link:        Ethernet, ARP
* Network:     IPv4, IPv6
* Transport:   TCP, UDP, ICMP, ICMPv6
* Application: DNS (queries/responses), plaintext HTTP

Malformed or truncated packets are logged at DEBUG and skipped (``parse_packet``
returns ``None``) rather than raising, so a single bad frame never stops a
capture.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass
from struct import error as struct_error
from typing import TYPE_CHECKING, Any

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

if TYPE_CHECKING:
    from scapy.packet import Packet

logger = logging.getLogger(__name__)

# Well-known ports we treat as plaintext HTTP for opportunistic parsing.
HTTP_PORTS = frozenset({80, 8080, 8000})

# HTTP request methods we recognize when sniffing a Raw TCP payload.
_HTTP_METHODS = (
    b"GET",
    b"POST",
    b"PUT",
    b"DELETE",
    b"HEAD",
    b"OPTIONS",
    b"PATCH",
    b"TRACE",
    b"CONNECT",
)

# Form field names that signal a plaintext credential in a query string or body.
# Used only to *flag* that credentials traversed the wire in the clear; the
# detector never captures, decodes, or logs the credential values themselves.
_CRED_FORM_MARKERS = (b"password=", b"passwd=", b"pwd=")

# Bytes of payload scanned for credential markers (covers request line, headers,
# and a small POST body without reading arbitrarily large payloads).
_CRED_SCAN_BYTES = 4096

# Ordered TCP flag bit -> canonical name. Order matters so formatted output is
# stable (e.g. always "SYN,ACK", never "ACK,SYN").
_TCP_FLAGS: tuple[tuple[int, str], ...] = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)


@dataclass
class PacketEvent:
    """A normalized, protocol-agnostic view of a single packet.

    The core fields mirror the data model in ``ARCHITECTURE.md``. Fields are
    ``Optional`` where a layer may legitimately be absent (e.g. an ARP packet
    has no IP addresses or TTL, a UDP packet has no TCP flags).

    Attributes:
        timestamp: Capture time as a Unix epoch float.
        src_ip: Source IP address, or ``None`` for non-IP packets.
        dst_ip: Destination IP address, or ``None`` for non-IP packets.
        src_port: Source transport port, or ``None`` if not applicable.
        dst_port: Destination transport port, or ``None`` if not applicable.
        protocol: Highest meaningful protocol label (e.g. ``"DNS"``, ``"HTTP"``,
            ``"TCP"``, ``"UDP"``, ``"ICMP"``, ``"ARP"``, ``"IPv6"``).
        length: Total captured frame length in bytes.
        tcp_flags: Comma-separated TCP flag names (e.g. ``"SYN,ACK"``), or
            ``None`` for non-TCP packets.
        ttl: IPv4 TTL or IPv6 hop limit, or ``None`` for non-IP packets.
        interface: Name of the capture source (interface or file); may be empty.
        dns_qname: Queried name for DNS packets, if present.
        dns_qr: ``False`` for a DNS query, ``True`` for a response.
        http_method: HTTP request method (e.g. ``"GET"``) if detected.
        http_host: HTTP ``Host`` header value if detected.
        http_credentials: A short, non-sensitive label naming the *kind* of
            plaintext credential observed in an unencrypted HTTP request (e.g.
            ``"basic-auth"``, ``"form-password"``). Never contains the credential
            value itself. ``None`` when no plaintext credential was seen.
    """

    timestamp: float
    src_ip: str | None
    dst_ip: str | None
    src_port: int | None
    dst_port: int | None
    protocol: str
    length: int
    tcp_flags: str | None
    ttl: int | None
    interface: str = ""

    # Optional application-layer enrichment.
    dns_qname: str | None = None
    dns_qr: bool | None = None
    http_method: str | None = None
    http_host: str | None = None
    http_credentials: str | None = None

    def as_dict(self) -> dict[str, Any]:
        """Return a plain ``dict`` representation (handy for JSON/logging)."""
        return asdict(self)

    def summary(self) -> str:
        """Return a compact one-line human-readable description."""
        if self.src_ip is not None:
            src = _endpoint(self.src_ip, self.src_port)
            dst = _endpoint(self.dst_ip, self.dst_port)
            endpoints = f"{src} -> {dst}"
        else:
            endpoints = "(no IP)"
        extra = ""
        if self.http_method:
            host = self.http_host or ""
            extra = f" {self.http_method} {host}".rstrip()
            if self.http_credentials:
                extra += f" !creds:{self.http_credentials}"
        elif self.dns_qname:
            direction = "resp" if self.dns_qr else "query"
            extra = f" {direction} {self.dns_qname}"
        elif self.tcp_flags:
            extra = f" [{self.tcp_flags}]"
        return f"{self.protocol:<5} {endpoints} {self.length}B{extra}"


def _endpoint(ip: str | None, port: int | None) -> str:
    """Format an ``ip:port`` endpoint, tolerating missing parts."""
    if ip is None:
        return "?"
    return f"{ip}:{port}" if port is not None else ip


def format_tcp_flags(flags: int) -> str:
    """Convert a raw TCP flags bitfield into canonical comma-separated names.

    Args:
        flags: The TCP flags byte (0-255).

    Returns:
        Names joined by commas in canonical order, e.g. ``"SYN,ACK"``. Returns
        an empty string if no flags are set.
    """
    return ",".join(name for bit, name in _TCP_FLAGS if flags & bit)


def _detect_http_credentials(head: bytes) -> str | None:
    """Flag plaintext credentials in an unencrypted HTTP request head.

    This is an intentionally shallow, *educational* check whose sole purpose is
    to demonstrate why unencrypted HTTP is unsafe. It returns only a short label
    naming the *kind* of credential seen; it never captures, decodes, or returns
    the credential value itself, so no secret material enters an event or a log.

    Args:
        head: The leading bytes of the TCP payload (request line + headers, and
            possibly a short body).

    Returns:
        ``"basic-auth"`` if an HTTP Basic ``Authorization`` header is present,
        ``"form-password"`` if a password form field appears in the query string
        or body, or ``None`` if neither is detected.
    """
    lowered = head.lower()
    if b"authorization: basic " in lowered:
        return "basic-auth"
    if any(marker in lowered for marker in _CRED_FORM_MARKERS):
        return "form-password"
    return None


def _extract_http(
    payload: bytes, src_port: int | None, dst_port: int | None
) -> tuple[str | None, str | None, str | None]:
    """Best-effort parse of a plaintext HTTP request from a TCP payload.

    Only request lines are parsed (method + ``Host`` header) plus a shallow,
    label-only credential check; this is an educational, plaintext-only feature
    and intentionally shallow.

    Args:
        payload: The raw TCP payload bytes.
        src_port: TCP source port (used to decide if this looks like HTTP).
        dst_port: TCP destination port.

    Returns:
        A ``(method, host, credentials)`` tuple; any element may be ``None``.
        ``credentials`` is a non-sensitive label, never a credential value.
    """
    looks_httpish = (src_port in HTTP_PORTS) or (dst_port in HTTP_PORTS)
    if not looks_httpish or not payload:
        return None, None, None

    # Only inspect the head of the payload; a request line is short.
    head = payload[:512]
    first_line, _, rest = head.partition(b"\r\n")
    parts = first_line.split(b" ")
    if len(parts) < 2 or parts[0] not in _HTTP_METHODS:
        return None, None, None
    method = parts[0].decode("ascii", "replace")

    host: str | None = None
    for line in rest.split(b"\r\n"):
        if line[:5].lower() == b"host:":
            host = line[5:].strip().decode("ascii", "replace")
            break

    # Credential scan gets a wider window so a POST body (which follows the
    # blank header line) is covered as well as the request line and headers.
    credentials = _detect_http_credentials(payload[:_CRED_SCAN_BYTES])
    return method, host, credentials


def _decode_qname(raw: object) -> str:
    """Decode a DNS qname (bytes or str) and strip the trailing dot."""
    if isinstance(raw, bytes):
        return raw.decode("ascii", "replace").rstrip(".")
    return str(raw).rstrip(".")


def _dns_first_qname(dns: Any) -> str | None:
    """Return the first DNS question name, or ``None`` if there is none.

    Scapy 2.5+ exposes ``qd`` as a ``PacketListField`` (a list of records);
    older releases exposed a single record. This handles both and, importantly,
    indexes into the list form so it does not trip the ``.qd``-scalar-access
    DeprecationWarning that fires on real dissected traffic.
    """
    if not getattr(dns, "qdcount", 0):
        return None
    qd = dns.qd
    if qd is None:
        return None
    # New API: qd is a list of question records.
    if isinstance(qd, (list, tuple)):
        if not qd:
            return None
        return _decode_qname(qd[0].qname)
    # Legacy API: qd is a single record.
    return _decode_qname(qd.qname)


def _classify_and_ports(
    packet: Packet,
    event: PacketEvent,
) -> None:
    """Fill in transport/application fields on ``event`` from ``packet``.

    Mutates ``event`` in place: sets ports, ``tcp_flags``, ``protocol`` (refined
    to the highest meaningful layer), and any DNS/HTTP enrichment.
    """
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        event.src_port = int(tcp.sport)
        event.dst_port = int(tcp.dport)
        event.tcp_flags = format_tcp_flags(int(tcp.flags))
        event.protocol = "TCP"
        # Opportunistic plaintext HTTP.
        if packet.haslayer(Raw):
            method, host, credentials = _extract_http(
                bytes(packet[Raw].load), event.src_port, event.dst_port
            )
            if method is not None:
                event.protocol = "HTTP"
                event.http_method = method
                event.http_host = host
                event.http_credentials = credentials
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        event.src_port = int(udp.sport)
        event.dst_port = int(udp.dport)
        event.protocol = "UDP"

    # DNS can ride on UDP or TCP; classify last so it wins over the transport.
    if packet.haslayer(DNS):
        dns = packet[DNS]
        event.protocol = "DNS"
        event.dns_qr = bool(int(dns.qr))
        qname = _dns_first_qname(dns)
        if qname is not None:
            event.dns_qname = qname

    # ICMP has no ports but is a distinct protocol worth labeling.
    if packet.haslayer(ICMP):
        event.protocol = "ICMP"


def parse_packet(
    packet: Packet,
    *,
    interface: str = "",
    timestamp: float | None = None,
) -> PacketEvent | None:
    """Normalize a Scapy packet into a :class:`PacketEvent`.

    Args:
        packet: The Scapy packet to parse.
        interface: Capture source label to record on the event.
        timestamp: Override capture time; defaults to ``packet.time`` when set,
            otherwise ``0.0``.

    Returns:
        A populated :class:`PacketEvent`, or ``None`` if the packet is malformed
        or truncated in a way that prevents parsing (logged at DEBUG).
    """
    try:
        ts = timestamp if timestamp is not None else float(getattr(packet, "time", 0.0))
        event = PacketEvent(
            timestamp=ts,
            src_ip=None,
            dst_ip=None,
            src_port=None,
            dst_port=None,
            protocol="OTHER",
            length=len(packet),
            tcp_flags=None,
            ttl=None,
            interface=interface,
        )

        # Network layer: IPv4 / IPv6 / ARP.
        if packet.haslayer(IP):
            ip = packet[IP]
            event.src_ip = str(ip.src)
            event.dst_ip = str(ip.dst)
            event.ttl = int(ip.ttl)
            event.protocol = "IPv4"
        elif packet.haslayer(IPv6):
            ip6 = packet[IPv6]
            event.src_ip = str(ip6.src)
            event.dst_ip = str(ip6.dst)
            event.ttl = int(ip6.hlim)  # hop limit is IPv6's TTL analogue
            event.protocol = "IPv6"
        elif packet.haslayer(ARP):
            arp = packet[ARP]
            event.src_ip = str(arp.psrc)
            event.dst_ip = str(arp.pdst)
            event.protocol = "ARP"
            return event  # ARP has no transport/application layers
        elif packet.haslayer(Ether):
            event.protocol = "Ethernet"
            return event

        _classify_and_ports(packet, event)
    except (IndexError, AttributeError, ValueError, UnicodeDecodeError, struct_error) as exc:
        logger.debug("Skipping malformed packet: %s", exc)
        return None
    else:
        return event


def parse_many(
    packets: list[Packet],
    *,
    interface: str = "",
) -> list[PacketEvent]:
    """Parse a list of packets, skipping any that fail to parse.

    Args:
        packets: Scapy packets to parse.
        interface: Capture source label to record on each event.

    Returns:
        The successfully parsed events (malformed packets are omitted).
    """
    events: list[PacketEvent] = []
    for pkt in packets:
        event = parse_packet(pkt, interface=interface)
        if event is not None:
            events.append(event)
    return events
