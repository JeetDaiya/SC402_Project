"""
formatter.py — Pretty-Print Helpers for TLS Handshake Analysis

Produces coloured, human-readable terminal output summarising the
ClientHello and ServerHello messages captured by the analyzer.

Uses ANSI escape codes for colour; no external dependencies.
"""

import os

from cipher_suites import get_cipher_name, get_key_exchange, has_forward_secrecy
from tls_parser import get_tls_version_name


# ---------------------------------------------------------------------------
# ANSI colour helpers
# ---------------------------------------------------------------------------

class _C:
    """Minimal ANSI colour constants for terminal output."""
    HEADER  = "\033[95m"        # Magenta
    BLUE    = "\033[94m"
    CYAN    = "\033[96m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    RED     = "\033[91m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"


_SEP = f"{_C.BLUE}{'─' * 64}{_C.RESET}"


# ---------------------------------------------------------------------------
# Public formatting functions
# ---------------------------------------------------------------------------

def print_banner() -> None:
    """Clear the screen and print a startup banner for the analyzer."""
    os.system("clear")
    print()
    print(f"{_C.BOLD}{_C.CYAN}╔══════════════════════════════════════════════════════╗{_C.RESET}")
    print(f"{_C.BOLD}{_C.CYAN}║         TLS Handshake Analyzer  (Scapy)              ║{_C.RESET}")
    print(f"{_C.BOLD}{_C.CYAN}║   Captures TLS metadata — no decryption performed    ║{_C.RESET}")
    print(f"{_C.BOLD}{_C.CYAN}╚══════════════════════════════════════════════════════╝{_C.RESET}")
    print()


def print_client_hello(src: str, dst: str, tls_version: int,
                        cipher_codes: list[int]) -> None:
    """
    Print a formatted summary of a ClientHello message.

    Parameters
    ----------
    src : str
        Source IP address (client).
    dst : str
        Destination IP address (server).
    tls_version : int
        TLS version advertised in the ClientHello.
    cipher_codes : list[int]
        List of cipher suite codes offered by the client.
    """
    version_str = get_tls_version_name(tls_version)

    print(_SEP)
    print(f"{_C.BOLD}{_C.GREEN}[ClientHello]{_C.RESET}  "
          f"{_C.YELLOW}{src}{_C.RESET} → {_C.YELLOW}{dst}{_C.RESET}")
    print(f"  TLS Version : {_C.CYAN}{version_str}{_C.RESET}")
    print(f"  Offered cipher suites ({len(cipher_codes)}):")

    for code in cipher_codes:
        name = get_cipher_name(code)
        kex  = get_key_exchange(name)
        fs   = has_forward_secrecy(kex)
        fs_tag = (f"{_C.GREEN}✓ FS{_C.RESET}" if fs
                  else f"{_C.RED}✗ No FS{_C.RESET}")
        print(f"    • 0x{code:04X}  {name}  [{fs_tag}]")

    print(_SEP)
    print()


def print_server_hello(src: str, dst: str, tls_version: int,
                        cipher_code: int) -> None:
    """
    Print a formatted summary of a ServerHello message, including the
    negotiated cipher suite, inferred key-exchange method, and whether
    forward secrecy is supported.

    Parameters
    ----------
    src : str
        Source IP address (server).
    dst : str
        Destination IP address (client).
    tls_version : int
        TLS version negotiated by the server.
    cipher_code : int
        The single cipher suite code selected by the server.
    """
    cipher_name = get_cipher_name(cipher_code)
    kex         = get_key_exchange(cipher_name)
    fs          = has_forward_secrecy(kex)
    version_str = get_tls_version_name(tls_version)

    fs_label = (f"{_C.GREEN}✓ YES — session keys are ephemeral{_C.RESET}"
                if fs else
                f"{_C.RED}✗ NO — static key exchange{_C.RESET}")

    print(_SEP)
    print(f"{_C.BOLD}{_C.HEADER}[ServerHello]{_C.RESET}  "
          f"{_C.YELLOW}{src}{_C.RESET} → {_C.YELLOW}{dst}{_C.RESET}")
    print(f"  TLS Version       : {_C.CYAN}{version_str}{_C.RESET}")
    print(f"  Selected Suite    : {_C.BOLD}{cipher_name}{_C.RESET}  "
          f"(0x{cipher_code:04X})")
    print(f"  Key Exchange      : {_C.BOLD}{kex}{_C.RESET}")
    print(f"  Forward Secrecy   : {fs_label}")
    print(_SEP)
    print()
