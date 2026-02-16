#!/usr/bin/env python3
"""
analyzer.py — TLS Handshake Analyzer (Entry Point)

Sniffs live network traffic on TCP port 443 using Scapy, detects TLS
handshake records, and prints a human-readable summary of:
  • Cipher suites offered by the client  (ClientHello)
  • Cipher suite selected by the server  (ServerHello)
  • Inferred key-exchange algorithm      (RSA / DHE / ECDHE)
  • Forward secrecy status

Usage (requires root / sudo):
    sudo python3 analyzer.py                      # sniff on default iface
    sudo python3 analyzer.py -i eth0              # specific interface
    sudo python3 analyzer.py -i wlan0 -c 50       # capture 50 packets

Press Ctrl-C to stop at any time.

NOTE: This tool does NOT decrypt any TLS traffic.
"""

import argparse
import sys

from scapy.all import sniff, IP, Raw

from tls_parser import (
    is_tls_handshake,
    parse_client_hello,
    parse_server_hello,
)
from formatter import (
    print_banner,
    print_client_hello,
    print_server_hello,
)


# ---------------------------------------------------------------------------
# Packet processing callback
# ---------------------------------------------------------------------------

def packet_callback(pkt) -> None:
    """
    Scapy per-packet callback.

    Steps:
      1. Verify the packet carries an IP layer and a Raw (TCP payload) layer.
      2. Check if the payload begins with a TLS Handshake record (type 22).
      3. Attempt to parse it as a ClientHello or ServerHello.
      4. Delegate to the formatter for human-readable output.
    """
    # We need IP addresses and raw TCP payload
    if not pkt.haslayer(IP) or not pkt.haslayer(Raw):
        return

    raw_data: bytes = bytes(pkt[Raw].load)

    # ── Is this a TLS Handshake record? ────────────────────────────────
    if not is_tls_handshake(raw_data):
        return

    src_ip: str = pkt[IP].src
    dst_ip: str = pkt[IP].dst

    # ── Try ClientHello ────────────────────────────────────────────────
    client_hello = parse_client_hello(raw_data)
    if client_hello is not None:
        print_client_hello(
            src=src_ip,
            dst=dst_ip,
            tls_version=client_hello["tls_version"],
            cipher_codes=client_hello["cipher_suites"],
        )
        return

    # ── Try ServerHello ────────────────────────────────────────────────
    server_hello = parse_server_hello(raw_data)
    if server_hello is not None:
        print_server_hello(
            src=src_ip,
            dst=dst_ip,
            tls_version=server_hello["tls_version"],
            cipher_code=server_hello["cipher_suite"],
        )
        return


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """Parse CLI arguments and start the Scapy sniffer."""

    parser = argparse.ArgumentParser(
        description="TLS Handshake Analyzer — sniff and analyse TLS metadata "
                    "(no decryption).",
    )
    parser.add_argument(
        "-i", "--interface",
        default=None,
        help="Network interface to sniff on (e.g. eth0, wlan0). "
             "Defaults to Scapy's auto-detected interface.",
    )
    parser.add_argument(
        "-c", "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 = unlimited, stop with Ctrl-C).",
    )
    args = parser.parse_args()

    # ── Print startup banner ───────────────────────────────────────────
    print_banner()

    iface_label = args.interface if args.interface else "default"
    count_label = args.count if args.count else "unlimited"
    print(f"  Sniffing on interface : {iface_label}")
    print(f"  Packet count         : {count_label}")
    print(f"  BPF filter           : tcp port 443")
    print(f"\n  Press Ctrl-C to stop.\n")

    # ── Start sniffing ─────────────────────────────────────────────────
    try:
        sniff(
            iface=args.interface,
            filter="tcp port 443",
            prn=packet_callback,
            count=args.count,
            store=False,           # Don't keep packets in memory
        )
    except PermissionError:
        print("\n[ERROR] Permission denied. Run with sudo:\n"
              "    sudo python3 analyzer.py\n",
              file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print(f"\n  Stopped by user. Goodbye!\n")


if __name__ == "__main__":
    main()
