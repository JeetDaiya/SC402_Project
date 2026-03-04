# TLS Handshake Analyzer

A Python 3 tool that uses **Scapy** to capture live network traffic on TCP port 443, detect TLS handshake messages, and display a human-readable analysis of cipher suite negotiation, key exchange methods, and forward secrecy status.

> **Academic context** — Built for a computer security course to demonstrate TLS cryptographic concepts. No traffic is decrypted; only handshake metadata is inspected.

## Project Structure

| File | Purpose |
|---|---|
| `analyzer.py` | Entry point – CLI args, Scapy sniffing loop |
| `tls_parser.py` | Raw-byte parser for TLS records and handshake messages |
| `cipher_suites.py` | Cipher suite lookup table & key-exchange / forward-secrecy helpers |
| `formatter.py` | Coloured terminal output for ClientHello / ServerHello |

## Prerequisites

- Python 3.10+
- Scapy (`pip install scapy`)
- Root / sudo privileges (required for raw packet capture)

## Installation

```bash
cd /path/to/crypto
pip install -r requirements.txt
```

## Usage

```bash
# Sniff on the default interface (unlimited packets)
sudo python3 analyzer.py

# Specify an interface and packet count
sudo python3 analyzer.py -i eth0 -c 100

# Show help
python3 analyzer.py --help
```

Press **Ctrl-C** to stop capturing at any time.

## Sample Output

```
╔══════════════════════════════════════════════════════╗
║         TLS Handshake Analyzer  (Scapy)              ║
║   Captures TLS metadata — no decryption performed    ║
╚══════════════════════════════════════════════════════╝

────────────────────────────────────────────────────────────────
[ClientHello]  192.168.1.5 → 93.184.216.34
  TLS Version : TLS 1.2
  Offered cipher suites (3):
    • 0xC02F  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256  [✓ FS]
    • 0x009C  TLS_RSA_WITH_AES_128_GCM_SHA256         [✗ No FS]
    • 0x1301  TLS_AES_128_GCM_SHA256                   [✓ FS]
────────────────────────────────────────────────────────────────

────────────────────────────────────────────────────────────────
[ServerHello]  93.184.216.34 → 192.168.1.5
  TLS Version       : TLS 1.2
  Selected Suite    : TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256  (0xC02F)
  Key Exchange      : ECDHE
  Forward Secrecy   : ✓ YES — session keys are ephemeral
────────────────────────────────────────────────────────────────
```
────────────────────────────────────────────────────────────────
[ClientHello]  192.168.1.5 → 93.184.216.34
  TLS Version : TLS 1.2
  Offered cipher suites (3):
    • 0xC02F  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256  [✓ FS]
    • 0x009C  TLS_RSA_WITH_AES_128_GCM_SHA256         [✗ No FS]
    • 0x1301  TLS_AES_128_GCM_SHA256                   [✓ FS]
────────────────────────────────────────────────────────────────

### Understanding the Output
- **Offered cipher suites**: The list of cryptographic algorithms the client (e.g., your browser) supports and is proposing to the server. A higher number (like 17) just means the client is compatible with many different server configurations.
- **Selected Suite**: The single algorithm the server chose to use for this connection.


## Key Concepts Demonstrated

| Concept | How It's Shown |
|---|---|
| **Cipher suite negotiation** | ClientHello lists offered suites; ServerHello shows the selected one |
| **Key exchange** | Extracted from the cipher suite name (ECDHE, DHE, or RSA) |
| **Forward secrecy** | ECDHE / DHE → ✓ (ephemeral keys); RSA → ✗ (static key) |

## Limitations

- Does **not** decrypt any TLS traffic.
- Does **not** implement any cryptographic algorithms.
- TLS 1.3 encrypted handshake extensions are not parsed (only the outer record is inspected).
- Requires root / sudo for raw packet capture.
