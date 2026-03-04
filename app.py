#!/usr/bin/env python3
import threading
import time
import signal
import sys
import uuid
import logging
from flask import Flask, render_template, jsonify
from scapy.all import sniff, IP, Raw

from tls_parser import is_tls_handshake, parse_client_hello, parse_server_hello
from cipher_suites import get_cipher_name, get_key_exchange, has_forward_secrecy

# Configuration
INTERFACE = None  # Auto-detect
PACKET_LIMIT = 100  # Keep last 100 packets in memory
PORT = 5000

# Global storage
packets = []
packet_lock = threading.Lock()
stop_sniffing = threading.Event()

app = Flask(__name__)
log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)  # Silence Flask logs

def packet_callback(pkt):
    """
    Process captured packets and add to global list if TLS handshake.
    """
    if not pkt.haslayer(IP) or not pkt.haslayer(Raw):
        return

    raw_data = bytes(pkt[Raw].load)
    if not is_tls_handshake(raw_data):
        return

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    timestamp = pkt.time
    pkt_id = str(uuid.uuid4())

    # Try parsing ClientHello
    client_hello = parse_client_hello(raw_data)
    if client_hello:
        cipher_names = [get_cipher_name(c) for c in client_hello["cipher_suites"]]
        with packet_lock:
            packets.append({
                "id": pkt_id,
                "timestamp": timestamp,
                "src": src_ip,
                "dst": dst_ip,
                "msg_type": "ClientHello",
                "tls_version": hex(client_hello["tls_version"]),
                "cipher_count": len(client_hello["cipher_suites"]),
                "cipher_list": cipher_names,
                "has_fs": False,
                "cipher_suite": "N/A"
            })
            if len(packets) > PACKET_LIMIT:
                packets.pop(0)
        return

    # Try parsing ServerHello
    server_hello = parse_server_hello(raw_data)
    if server_hello:
        cipher_code = server_hello["cipher_suite"]
        cipher_name = get_cipher_name(cipher_code)
        kex = get_key_exchange(cipher_name)
        fs = has_forward_secrecy(kex)

        with packet_lock:
            packets.append({
                "id": pkt_id,
                "timestamp": timestamp,
                "src": src_ip,
                "dst": dst_ip,
                "msg_type": "ServerHello",
                "tls_version": hex(server_hello["tls_version"]),
                "cipher_count": 1,
                "cipher_list": [cipher_name],
                "has_fs": fs,
                "cipher_suite": cipher_name
            })
            if len(packets) > PACKET_LIMIT:
                packets.pop(0)
        return

def start_sniffer():
    """Background thread to run Scapy sniff."""
    print(f" * Sniffer started on port 443...")
    try:
        sniff(
            filter="tcp port 443",
            prn=packet_callback,
            store=False
        )
    except Exception as e:
        print(f"Error in sniffer: {e}")

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/packets')
def get_packets():
    with packet_lock:
        return jsonify(list(packets))

def signal_handler(sig, frame):
    print('\nExiting...')
    sys.exit(0)

if __name__ == '__main__':
    signal.signal(signal.SIGINT, signal_handler)
    
    # Start sniffer in background thread
    sniff_thread = threading.Thread(target=start_sniffer, daemon=True)
    sniff_thread.start()
    
    print(f" * Starting Web UI at http://localhost:{PORT}")
    app.run(host='0.0.0.0', port=PORT, debug=False)
