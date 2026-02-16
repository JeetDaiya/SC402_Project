"""
cipher_suites.py — Cipher Suite Lookup Table & Helpers

Provides a mapping of common TLS cipher suite codes to their IANA-registered
names, along with utility functions to extract the key-exchange algorithm and
determine forward secrecy support.

This module does NOT implement any cryptographic operations.
"""

# ---------------------------------------------------------------------------
# Cipher suite code → IANA name mapping
# Covers the most widely-deployed suites in TLS 1.0 – 1.3.
# Reference: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml
# ---------------------------------------------------------------------------

CIPHER_SUITES = {
    # ── TLS 1.3 suites (no key-exchange component in name) ─────────────
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",

    # ── ECDHE + RSA ────────────────────────────────────────────────────
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",

    # ── ECDHE + ECDSA ─────────────────────────────────────────────────
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",

    # ── DHE + RSA ──────────────────────────────────────────────────────
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA384",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",

    # ── RSA (static key exchange — no forward secrecy) ─────────────────
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",

    # ── Legacy / other ─────────────────────────────────────────────────
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
}


def get_cipher_name(code: int) -> str:
    """
    Return the human-readable cipher suite name for a 2-byte code.

    If the code is not in the lookup table, return a hex-formatted
    placeholder so the analyst can research it manually.
    """
    return CIPHER_SUITES.get(code, f"Unknown (0x{code:04X})")


def get_key_exchange(cipher_name: str) -> str:
    """
    Infer the key-exchange algorithm from the cipher suite name.

    TLS 1.3 suites do not embed a key-exchange token in the name because
    they *always* use ephemeral Diffie-Hellman (ECDHE).  For TLS 1.2 and
    earlier, the algorithm is the first token after "TLS_".

    Returns one of: "ECDHE", "DHE", "RSA", or "Unknown".
    """
    upper = cipher_name.upper()

    # TLS 1.3 suites always use ECDHE key exchange
    if upper.startswith("TLS_AES") or upper.startswith("TLS_CHACHA20"):
        return "ECDHE"

    if "ECDHE" in upper:
        return "ECDHE"
    if "DHE" in upper:
        return "DHE"
    if upper.startswith("TLS_RSA"):
        return "RSA"

    return "Unknown"


def has_forward_secrecy(key_exchange: str) -> bool:
    """
    Determine whether the given key-exchange method provides
    forward secrecy (also called perfect forward secrecy).

    Ephemeral key exchanges (DHE, ECDHE) generate a fresh key pair for
    every session, so compromising the server's long-term private key
    does not expose past session keys.

    RSA key exchange does NOT provide forward secrecy because the same
    server private key is used to decrypt the pre-master secret.
    """
    return key_exchange in ("ECDHE", "DHE")
