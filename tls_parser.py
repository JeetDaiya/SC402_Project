"""
tls_parser.py — Raw-Byte TLS Record & Handshake Parser

Parses TLS record headers and handshake messages directly from raw TCP
payload bytes.  This avoids a dependency on Scapy's optional TLS layer
(which requires the heavy `cryptography` library) and keeps the project
lightweight and self-contained.

Reference RFCs:
  - RFC 5246  (TLS 1.2 record / handshake format)
  - RFC 8446  (TLS 1.3)

This module does NOT perform any decryption.
"""

import struct


# ---------------------------------------------------------------------------
# TLS constants
# ---------------------------------------------------------------------------

# TLS record content types
CONTENT_TYPE_HANDSHAKE = 22

# Handshake message types
HANDSHAKE_CLIENT_HELLO = 1
HANDSHAKE_SERVER_HELLO = 2

# Friendly labels for TLS versions
TLS_VERSIONS = {
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}


def get_tls_version_name(version_code: int) -> str:
    """Return a human-readable TLS version string."""
    return TLS_VERSIONS.get(version_code, f"Unknown (0x{version_code:04X})")


# ---------------------------------------------------------------------------
# Record-layer helpers
# ---------------------------------------------------------------------------

def is_tls_handshake(data: bytes) -> bool:
    """
    Check whether *data* starts with a TLS Handshake record header.

    TLS record header layout (5 bytes):
        Byte 0      : ContentType  (22 = Handshake)
        Bytes 1-2   : ProtocolVersion
        Bytes 3-4   : Length of the following fragment
    """
    if len(data) < 6:          # Need record header (5) + at least 1 byte
        return False
    return data[0] == CONTENT_TYPE_HANDSHAKE


def _get_handshake_type(data: bytes) -> int | None:
    """
    Return the handshake message type from the first byte after the
    5-byte TLS record header, or None if the payload is too short.
    """
    if len(data) < 6:
        return None
    return data[5]             # First byte of the handshake body


# ---------------------------------------------------------------------------
# ClientHello parser
# ---------------------------------------------------------------------------

def parse_client_hello(data: bytes) -> dict | None:
    """
    Parse a TLS ClientHello message and return a dict with:
        {
            "tls_version": int,       # e.g. 0x0303
            "cipher_suites": [int],   # list of 2-byte cipher suite codes
        }

    Returns None if *data* is not a valid ClientHello.

    ClientHello layout (byte offsets relative to record body, i.e. data[5:]):
        Byte 0      : HandshakeType (must be 1)
        Bytes 1-3   : Length (3 bytes, big-endian)
        Bytes 4-5   : ClientVersion
        Bytes 6-37  : Random (32 bytes)
        Byte 38     : SessionID length (N)
        Bytes 39..  : SessionID (N bytes)
        Next 2 bytes: CipherSuites length (M)  — in bytes, each suite is 2 B
        Next M bytes: CipherSuites
        ...         : (compression methods & extensions follow, not parsed)
    """
    if not is_tls_handshake(data):
        return None

    hs_type = _get_handshake_type(data)
    if hs_type != HANDSHAKE_CLIENT_HELLO:
        return None

    body = data[5:]  # Skip TLS record header

    # Minimum ClientHello: type(1) + len(3) + ver(2) + random(32) + sess_len(1)
    if len(body) < 39:
        return None

    client_version = struct.unpack("!H", body[4:6])[0]

    # Session ID
    session_id_len = body[38]
    offset = 39 + session_id_len

    # Cipher suites
    if offset + 2 > len(body):
        return None
    cs_length = struct.unpack("!H", body[offset:offset + 2])[0]
    offset += 2

    if offset + cs_length > len(body):
        return None

    cipher_suites = []
    for i in range(0, cs_length, 2):
        code = struct.unpack("!H", body[offset + i:offset + i + 2])[0]
        cipher_suites.append(code)

    return {
        "tls_version": client_version,
        "cipher_suites": cipher_suites,
    }


# ---------------------------------------------------------------------------
# ServerHello parser
# ---------------------------------------------------------------------------

def parse_server_hello(data: bytes) -> dict | None:
    """
    Parse a TLS ServerHello message and return a dict with:
        {
            "tls_version": int,       # e.g. 0x0303
            "cipher_suite": int,      # single 2-byte cipher suite code
        }

    Returns None if *data* is not a valid ServerHello.

    ServerHello layout (byte offsets relative to record body, i.e. data[5:]):
        Byte 0      : HandshakeType (must be 2)
        Bytes 1-3   : Length
        Bytes 4-5   : ServerVersion
        Bytes 6-37  : Random (32 bytes)
        Byte 38     : SessionID length (N)
        Bytes 39..  : SessionID (N bytes)
        Next 2 bytes: Selected CipherSuite
        Next 1 byte : Selected CompressionMethod
        ...         : (extensions follow, not parsed)
    """
    if not is_tls_handshake(data):
        return None

    hs_type = _get_handshake_type(data)
    if hs_type != HANDSHAKE_SERVER_HELLO:
        return None

    body = data[5:]  # Skip TLS record header

    if len(body) < 39:
        return None

    server_version = struct.unpack("!H", body[4:6])[0]

    # Session ID
    session_id_len = body[38]
    offset = 39 + session_id_len

    # Selected cipher suite (2 bytes)
    if offset + 2 > len(body):
        return None
    cipher_suite = struct.unpack("!H", body[offset:offset + 2])[0]

    return {
        "tls_version": server_version,
        "cipher_suite": cipher_suite,
    }
