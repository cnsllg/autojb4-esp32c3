#!/usr/bin/env python3
"""AutoJB4 Python PoC: the ESP32 firmware logic running on a plain PC.

No ESP / extra hardware required. The PC only needs Python 3 + the
`cryptography` package and must be on the same LAN as the PS4:

    python -m pip install cryptography

Core behaviour mirrored from the ESP32 firmware (src/firmware/src):
  * PS4 discovery (UDP 987 SRCH/WAKEUP, Device Discovery Protocol)
  * Pairing/login over TCP 997 (RSA-2048 OAEP-SHA1 + AES-128-CBC stream)
  * User's Guide navigation via RemoteControl macro, or startTitle boot
  * UDP 53 DNS server: manuals.* redirect, Sony update/telemetry blocklist,
    upstream forwarding, Entry4 handshake DNS signals
  * HTTP/HTTPS redirect + /__autojb4/* handshake endpoints (self-signed cert)
  * --watch daemon: auto-trigger once per PS4 boot / Rest-Mode wake (latched)

See poc/README.md for full usage. Run with --loopback-test to verify the
whole client against the repo's mock PS4 on 127.0.0.1 (no PS4 needed).
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import NameOID

# --------------------------------------------------------------------------
# Constants mirrored from src/components/ps4_protocol and the firmware
# --------------------------------------------------------------------------

# Exact Sony RSA-2048 public key embedded in the firmware
# (src/firmware/main/ps4_crypto.cpp, also in mock_ps4.py).
SONY_PUBLIC_KEY_PEM = b"""-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxfAO/MDk5ovZpp7xlG9J
JKc4Sg4ztAz+BbOt6Gbhub02tF9bryklpTIyzM0v817pwQ3TCoigpxEcWdTykhDL
cGhAbcp6E7Xh8aHEsqgtQ/c+wY1zIl3fU//uddlB1XuipXthDv6emXsyyU/tJWqc
zy9HCJncLJeYo7MJvf2TE9nnlVm1x4flmD0k1zrvb3MONqoZbKb/TQVuVhBv7SM+
U5PSi3diXIx1Nnj4vQ8clRNUJ5X1tT9XfVmKQS1J513XNZ0uYHYRDzQYujpLWucu
ob7v50wCpUm3iKP1fYCixMP6xFm0jPYz1YQaMV35VkYwc40qgk3av0PDS+1G0dCm
swIDAQAB
-----END PUBLIC KEY-----
"""

DDP_PORT = 987
TCP_PORT = 997
DDP_VERSION = "00020020"
BROWSER_TITLE_ID = "NPXS20102"
DEFAULT_MACRO = "up,right*10,left,enter,wait:600,up*3,enter,wait:400,enter"
CLIENT_HELLO_MAGIC = 0x6F636370
CLIENT_HELLO_VERSION = 0x00020000

# Packet types (packets.hpp)
PT_BYE, PT_LOGIN_RESULT, PT_BOOT, PT_BOOT_RESULT = 4, 7, 10, 11
PT_SERVER_STATUS, PT_STATUS, PT_STANDBY, PT_STANDBY_RESULT = 18, 20, 26, 27
PT_REMOTE_CONTROL, PT_LOGIN, PT_HANDSHAKE = 28, 30, 32

# Remote ops (packets.hpp RemoteOp)
OP_UP, OP_DOWN, OP_RIGHT, OP_LEFT = 1, 2, 4, 8
OP_ENTER, OP_BACK, OP_OPTION, OP_PS = 16, 32, 64, 128
OP_KEY_OFF, OP_CANCEL, OP_OPEN_RC, OP_CLOSE_RC = 256, 512, 1024, 2048

REMOTE_OPS = {
    "up": OP_UP, "down": OP_DOWN, "right": OP_RIGHT, "left": OP_LEFT,
    "enter": OP_ENTER, "x": OP_ENTER, "cross": OP_ENTER,
    "back": OP_BACK, "o": OP_BACK, "circle": OP_BACK,
    "option": OP_OPTION, "options": OP_OPTION,
    "ps": OP_PS, "cancel": OP_CANCEL,
}
OP_NAMES = {v: k for k, v in REMOTE_OPS.items() if k in
            ("up", "down", "right", "left", "enter", "back", "option", "ps", "cancel")}
OP_NAMES.update({OP_KEY_OFF: "key_off", OP_OPEN_RC: "open_rc", OP_CLOSE_RC: "close_rc"})

LOGIN_RESULTS = {
    0: "OK", 20: "PIN needed (show the 8-digit PIN on the PS4, then retry with --pin)",
    21: "No matching PSN/offline Account ID on PS4 (credential mismatch)",
    22: "PS4 login passcode required (retry with --passcode)",
    23: "PIN unmatched", 24: "Passcode unmatched", 30: "Login manager busy",
}

SONY_BLOCKED_SUFFIXES = [
    "update.playstation.net", "dl.playstation.net", "ena.net.playstation.net",
    "post.net.playstation.net", "telemetry.api.playstation.com",
    "asm.np.community.playstation.net", "ps4updptl.llnwd.net",
    "playstation.net.akamaized.net",
]
DEFAULT_REDIRECT_DOMAINS = "manuals.playstation.net,manuals.playstation.com"
DEFAULT_REDIRECT_TARGET = "https://e4.alexutzu.pro/auto"
SIGNAL_DOMAINS = {
    "autojb4-start.playstation.net": "start", "autojb4-start.playstation.com": "start",
    "autojb4-done.playstation.net": "done", "autojb4-done.playstation.com": "done",
    "autojb4-fail.playstation.net": "fail", "autojb4-fail.playstation.com": "fail",
}
DNS_TYPE_A, DNS_CLASS_IN = 1, 1


class PocError(Exception):
    """Network/protocol failure (maps to firmware SessionResult errors)."""


def log(*args) -> None:
    print("[poc]", *args, flush=True)


# --------------------------------------------------------------------------
# Credential helpers (mirrors ps4_crypto.cpp account_id_to_credential)
# --------------------------------------------------------------------------

def derive_credential(decimal_account_id: str) -> str:
    """Decimal Account ID string -> SHA-256 -> 64-char hex user-credential."""
    if not re.fullmatch(r"\d+", decimal_account_id or ""):
        raise PocError("decimal Account ID must be an unsigned decimal string")
    return hashlib.sha256(decimal_account_id.encode("ascii")).hexdigest()


def resolve_credential(args) -> str | None:
    if getattr(args, "decimal_account_id", None):
        cred = derive_credential(args.decimal_account_id)
        log(f"derived credential from decimal Account ID: {cred}")
        return cred
    cred = (getattr(args, "credential", None) or os.environ.get("AUTOJB4_CREDENTIAL") or "").strip()
    if not cred:
        return None
    if not re.fullmatch(r"[0-9a-fA-F]{64}", cred):
        raise PocError("credential must be exactly 64 hex characters")
    return cred.lower()


# --------------------------------------------------------------------------
# Packet builders (byte-for-byte mirrors of ps4_protocol/src/packets.cpp)
# --------------------------------------------------------------------------

def pad16_size(n: int) -> int:
    return 0 if n == 0 else ((n + 15) // 16) * 16


def _packet(declared_len: int, ptype: int) -> bytearray:
    buf = bytearray(pad16_size(declared_len))
    if ptype in (CLIENT_HELLO_MAGIC, PT_HANDSHAKE):
        buf = bytearray(declared_len)
    struct.pack_into("<I", buf, 0, declared_len)
    struct.pack_into("<I", buf, 4, ptype)
    return buf


def _put_str(buf: bytearray, off: int, field_len: int, text: str) -> None:
    raw = text.encode("ascii", "ignore")[:field_len]
    buf[off:off + len(raw)] = raw


def build_client_hello() -> bytes:
    buf = _packet(28, CLIENT_HELLO_MAGIC)
    struct.pack_into("<I", buf, 8, CLIENT_HELLO_VERSION)
    return bytes(buf)


def build_handshake(encrypted_key: bytes, seed: bytes) -> bytes:
    buf = _packet(280, PT_HANDSHAKE)
    buf[8:264] = encrypted_key
    buf[264:280] = seed
    return bytes(buf)


def build_login(credential: str, pin: str = "", passcode: str = "",
                app_label: str = "AutoJB4", os_version: str = "4.4",
                model: str = "AutoJB4 ESP32", info_magic: int = 0x00000201) -> bytes:
    buf = _packet(384, PT_LOGIN)
    _put_str(buf, 8, 4, passcode)
    struct.pack_into("<I", buf, 12, info_magic)
    _put_str(buf, 16, 64, credential)
    _put_str(buf, 80, 256, app_label)
    _put_str(buf, 336, 16, os_version)
    _put_str(buf, 352, 16, model)
    _put_str(buf, 368, 16, pin)
    return bytes(buf)


def build_status(status: int = 0) -> bytes:
    buf = _packet(12, PT_STATUS)
    struct.pack_into("<I", buf, 8, status)
    return bytes(buf)


def build_boot(title_id: str, boot2: bool = False) -> bytes:
    if boot2:
        buf = _packet(108, 36)
        _put_str(buf, 92, 16, title_id)
    else:
        buf = _packet(24, PT_BOOT)
        _put_str(buf, 8, 16, title_id)
    return bytes(buf)


def build_remote_control(op: int, hold_ms: int = 0) -> bytes:
    buf = _packet(16, PT_REMOTE_CONTROL)
    struct.pack_into("<I", buf, 8, op)
    struct.pack_into("<I", buf, 12, hold_ms)
    return bytes(buf)


def build_standby() -> bytes:
    return bytes(_packet(8, PT_STANDBY))


def build_bye() -> bytes:
    return bytes(_packet(8, PT_BYE))


def parse_result(data: bytes) -> tuple[int, int]:
    """Return (packet_type, int32 result) of a decrypted result packet."""
    ptype, result = struct.unpack_from("<Ii", data, 4)
    return ptype, result


# --------------------------------------------------------------------------
# Remote macro parsing/timing (mirrors ps4_protocol/src/macro.cpp)
# --------------------------------------------------------------------------

@dataclass
class RemoteStep:
    is_wait: bool = False
    op: int = OP_ENTER
    wait_ms: int = 0


def parse_remote_macro(spec: str) -> list[RemoteStep]:
    steps: list[RemoteStep] = []
    for raw in spec.split(","):
        tok = raw.strip().lower()
        if not tok:
            raise PocError(f"empty token in macro: {spec!r}")
        if tok.startswith("wait:"):
            ms_str = tok[5:]
            if not ms_str.isdigit() or not (50 <= int(ms_str) <= 10000):
                raise PocError(f"invalid wait token {tok!r} (need wait:50..10000)")
            steps.append(RemoteStep(is_wait=True, wait_ms=int(ms_str)))
            continue
        name, count = tok, 1
        if "*" in tok:
            name, _, count_str = tok.partition("*")
            if not count_str.isdigit() or not (1 <= int(count_str) <= 30):
                raise PocError(f"invalid repeat count in token {tok!r}")
            count = int(count_str)
        if name not in REMOTE_OPS:
            raise PocError(f"unknown remote key {name!r}")
        steps.extend(RemoteStep(op=REMOTE_OPS[name]) for _ in range(count))
    if not steps:
        raise PocError("empty remote macro")
    return steps


def step_timing(op: int, is_initial_up: bool, key_delay_ms: int) -> tuple[int, int]:
    """(press_ms, settle_ms) — mirror of compute_remote_step_timing."""
    if op == OP_PS:
        return 500, max(1000, key_delay_ms)
    if is_initial_up and op == OP_UP:
        return 80, max(200, key_delay_ms)
    return 50, key_delay_ms


# --------------------------------------------------------------------------
# DDP discovery (UDP 987) — mirrors ps4_protocol/src/ddp.cpp
# --------------------------------------------------------------------------

def build_ddp_command(verb: str, credential: str = "") -> bytes:
    msg = f"{verb} * HTTP/1.1\n"
    if credential:
        msg += f"user-credential:{credential}\nclient-type:a\nauth-type:C\n"
    msg += f"device-discovery-protocol-version:{DDP_VERSION}\n"
    return msg.encode("utf-8")


@dataclass
class DdpMessage:
    status_code: int = 0
    status_text: str = ""
    host_id: str = ""
    host_name: str = ""
    host_type: str = ""
    host_request_port: int = TCP_PORT
    system_version: str = ""
    running_app_titleid: str = ""
    running_app_name: str = ""
    user_credential: str = ""
    addr: str = ""


def parse_ddp(raw: bytes, addr: str = "") -> DdpMessage | None:
    text = raw.decode("utf-8", "ignore")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines or not lines[0].startswith("HTTP/1.1 "):
        return None
    msg = DdpMessage(addr=addr)
    rest = lines[0][9:]
    parts = rest.split(None, 1)
    try:
        msg.status_code = int(parts[0])
    except (ValueError, IndexError):
        return None
    msg.status_text = parts[1] if len(parts) > 1 else ""
    for line in lines[1:]:
        key, sep, val = line.partition(":")
        if not sep:
            continue
        key, val = key.strip().lower(), val.strip()
        if key == "host-id":
            msg.host_id = val
        elif key == "host-name":
            msg.host_name = val
        elif key == "host-type":
            msg.host_type = val
        elif key == "host-request-port":
            try:
                msg.host_request_port = int(val)
            except ValueError:
                pass
        elif key == "system-version":
            msg.system_version = val
        elif key == "running-app-titleid":
            msg.running_app_titleid = val
        elif key == "running-app-name":
            msg.running_app_name = val
        elif key == "user-credential":
            msg.user_credential = val
    return msg


def discover(target_ip: str = "255.255.255.255", port: int = DDP_PORT,
             timeout: float = 5.0) -> list[DdpMessage]:
    """Broadcast (or unicast) SRCH and collect PS4 responses."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if target_ip in ("255.255.255.255", ""):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            target_ip = "255.255.255.255"
        sock.bind(("0.0.0.0", 0))
        sock.settimeout(0.5)
        sock.sendto(build_ddp_command("SRCH"), (target_ip, port))
        deadline = time.monotonic() + timeout
        found: dict[str, DdpMessage] = {}
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            msg = parse_ddp(data, addr=f"{addr[0]}:{addr[1]}")
            if msg and msg.host_type:
                found[addr[0]] = msg
        return list(found.values())
    finally:
        sock.close()


def send_wakeup(ip: str, credential: str, verb: str = "WAKEUP") -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(build_ddp_command(verb, credential), (ip, DDP_PORT))
    finally:
        sock.close()


def capture_credential(timeout: float = 60.0, port: int = DDP_PORT) -> str | None:
    """MiM capture: listen on UDP 987 for the Second Screen app credentials."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.settimeout(1.0)
    log(f"listening on UDP {port} for {timeout:.0f}s — open the PS4 Second Screen app "
        "on your phone and select this PoC as the console...")
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            text = data.decode("utf-8", "ignore")
            m = re.search(r"(?im)^user-credential:\s*([0-9a-fA-F]{64})\s*$", text)
            if m:
                log(f"captured user-credential from {addr}: {m.group(1).lower()}")
                return m.group(1).lower()
    finally:
        sock.close()
    return None


# --------------------------------------------------------------------------
# Encrypted TCP 997 session (mirrors Ps4Session in ps4_client.cpp)
# --------------------------------------------------------------------------

class Ps4Session:
    def __init__(self, public_key_pem: bytes = SONY_PUBLIC_KEY_PEM):
        self.sock: socket.socket | None = None
        self.enc = None
        self.dec = None
        self.connected_at = 0.0
        self.public_key_pem = public_key_pem
        self.login_code: int | None = None

    # -- low level IO ------------------------------------------------------
    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("PS4 closed the connection")
            buf.extend(chunk)
        return bytes(buf)

    def _send_encrypted(self, pkt: bytes) -> None:
        self.sock.sendall(self.enc.update(pkt))

    def recv_packet(self) -> bytes:
        first = self.dec.update(self._recv_exact(16))
        (declared_len,) = struct.unpack_from("<I", first, 0)
        aligned = pad16_size(declared_len)
        if aligned > 16:
            rest = self.dec.update(self._recv_exact(aligned - 16))
            return first + rest
        return first

    def pump(self, duration_ms: int) -> None:
        """Wait, servicing ServerStatus heartbeats (ACK with Status)."""
        deadline = time.monotonic() + duration_ms / 1000.0
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            self.sock.settimeout(max(0.01, remaining))
            try:
                pkt = self.recv_packet()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                return
            if len(pkt) >= 12:
                ptype, _ = parse_result(pkt)
                if ptype == PT_SERVER_STATUS:
                    try:
                        self._send_encrypted(build_status(0))
                    except OSError:
                        return

    def wait_for_result(self, expected_type: int, timeout: float = 10.0) -> int:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PocError(f"timeout waiting for packet type {expected_type}")
            self.sock.settimeout(remaining)
            try:
                pkt = self.recv_packet()
            except socket.timeout as exc:
                raise PocError(f"timeout waiting for packet type {expected_type}") from exc
            if len(pkt) < 12:
                continue
            ptype, result = parse_result(pkt)
            if ptype == PT_SERVER_STATUS:
                self._send_encrypted(build_status(0))
                continue
            if ptype == expected_type:
                return result

    # -- handshake + login -------------------------------------------------
    def connect_and_login(self, ip: str, port: int, credential: str,
                          pin: str = "", passcode: str = "") -> int:
        self.connected_at = time.monotonic()
        try:
            self.sock = socket.create_connection((ip, port), timeout=5)
            self.sock.settimeout(5)
            self.sock.sendall(build_client_hello())
            shello = self._recv_exact(36)
        except OSError as exc:
            raise PocError(f"TCP connect/handshake to {ip}:{port} failed: {exc}") from exc

        ptype, result = struct.unpack_from("<I", shello, 4)[0], struct.unpack_from("<i", shello, 12)[0]
        if ptype != CLIENT_HELLO_MAGIC or result != 0:
            raise PocError(f"ServerHello invalid/rejected (type={ptype:#x}, result={result})")
        seed = shello[20:36]

        pub = serialization.load_pem_public_key(self.public_key_pem)
        aes_key = os.urandom(16)
        encrypted_key = pub.encrypt(
            aes_key,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
        )
        try:
            self.sock.sendall(build_handshake(encrypted_key, seed))
        except OSError as exc:
            raise PocError(f"Handshake send failed: {exc}") from exc

        cipher = Cipher(algorithms.AES(aes_key), modes.CBC(seed))
        self.enc = cipher.encryptor()
        self.dec = cipher.decryptor()

        try:
            self._send_encrypted(build_login(credential, pin=pin, passcode=passcode))
            code = self.wait_for_result(PT_LOGIN_RESULT, timeout=10.0)
        except OSError as exc:
            raise PocError(f"Login exchange failed: {exc}") from exc
        self.login_code = code
        if code == 0:
            self._send_encrypted(build_status(0))
        return code

    # -- actions ---
    def start_title(self, title_id: str, boot2: bool = False) -> int:
        self._send_encrypted(build_boot(title_id, boot2=boot2))
        expected = 37 if boot2 else PT_BOOT_RESULT
        return self.wait_for_result(expected, timeout=10.0)

    def standby(self) -> int:
        self._send_encrypted(build_standby())
        return self.wait_for_result(PT_STANDBY_RESULT, timeout=10.0)

    def send_remote_sequence(self, steps: list[RemoteStep], key_delay_ms: int = 80) -> bool:
        # PS4 ignores OPEN_RC if sent <1500 ms after TCP connect.
        since_connect_ms = (time.monotonic() - self.connected_at) * 1000
        if since_connect_ms < 1500:
            self.pump(int(1500 - since_connect_ms))
        self._send_encrypted(build_remote_control(OP_OPEN_RC))
        self.pump(120)
        seen_first_key = False
        for step in steps:
            if step.is_wait:
                self.pump(step.wait_ms)
                continue
            is_initial_up = (not seen_first_key and step.op == OP_UP)
            seen_first_key = True
            press_ms, settle_ms = step_timing(step.op, is_initial_up, key_delay_ms)
            log(f"remote: {OP_NAMES.get(step.op, step.op)}")
            self._send_encrypted(build_remote_control(step.op))
            self.pump(press_ms)
            self._send_encrypted(build_remote_control(OP_KEY_OFF))
            self.pump(settle_ms)
        self._send_encrypted(build_remote_control(OP_CLOSE_RC))
        self.pump(100)
        return True

    def send_ps_button(self) -> bool:
        return self.send_remote_sequence([RemoteStep(op=OP_PS)], key_delay_ms=1000)

    def bye(self) -> None:
        try:
            if self.enc is not None and self.sock is not None:
                self._send_encrypted(build_bye())
        except OSError:
            pass
        self.close()

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


# --------------------------------------------------------------------------
# DNS codec (mirrors ps4_protocol/src/dns_codec.cpp)
# --------------------------------------------------------------------------

@dataclass
class DnsQuery:
    tx_id: int
    flags: int
    qname: str
    qtype: int
    qclass: int
    question_end: int


def parse_dns_query(data: bytes) -> DnsQuery | None:
    if len(data) < 17:
        return None
    tx_id, flags, qdcount = struct.unpack_from(">HHH", data, 0)
    if flags & 0x8000 or qdcount == 0:
        return None
    off, labels = 12, []
    total = 0
    while off < len(data):
        lab_len = data[off]
        off += 1
        if lab_len == 0:
            break
        if lab_len & 0xC0 or off + lab_len > len(data) or total + lab_len > 253:
            return None
        labels.append(data[off:off + lab_len].decode("ascii", "ignore").lower())
        total += lab_len + (0 if not labels[:-1] else 1)
        off += lab_len
    if off + 4 > len(data) or not labels:
        return None
    qtype, qclass = struct.unpack_from(">HH", data, off)
    return DnsQuery(tx_id, flags, ".".join(labels), qtype, qclass, off + 4)


def domain_matches(qname: str, domain_list: str) -> bool:
    q = qname.strip().lower()
    for item in domain_list.split(","):
        pat = item.strip().lower()
        if pat and (q == pat or q.endswith("." + pat)):
            return True
    return False


def is_sony_blocked(qname: str) -> bool:
    return domain_matches(qname, ",".join(SONY_BLOCKED_SUFFIXES))


def signal_of(qname: str) -> str | None:
    return SIGNAL_DOMAINS.get(qname.strip().lower())


def is_ipv4_literal(target: str) -> bool:
    try:
        ipaddress.IPv4Address(target.strip())
        return True
    except (ValueError, AttributeError):
        return False


def build_redirect_url(target: str) -> str:
    t = (target or "").strip()
    if not t:
        return ""
    if t.lower().startswith(("http://", "https://")):
        return t
    out = "https://" + t
    if "/" not in t:
        out += "/"
    return out


def build_dns_a_response(query: bytes, q: DnsQuery, ipv4: str, ttl: int = 60) -> bytes:
    out = bytearray(query[:q.question_end])
    rd = q.flags & 0x0100
    struct.pack_into(">HHHHH", out, 2, 0x8080 | rd, 1, 1, 0, 0)
    out += struct.pack(">HHHIH", 0xC00C, DNS_TYPE_A, DNS_CLASS_IN, ttl, 4)
    out += socket.inet_aton(ipv4)
    return bytes(out)


def build_dns_empty_response(query: bytes, q: DnsQuery, rcode: int) -> bytes:
    out = bytearray(query[:q.question_end])
    rd = q.flags & 0x0100
    struct.pack_into(">HHHHH", out, 2, 0x8080 | rd | (rcode & 0xF), 1, 0, 0, 0)
    return bytes(out)


def lan_ip_towards(target_ip: str) -> str:
    """LAN IP used to reach target_ip (UDP routing lookup, sends nothing)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((target_ip, 53))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


@dataclass
class PocState:
    host_ip: str = "127.0.0.1"
    redirect_domains: str = DEFAULT_REDIRECT_DOMAINS
    redirect_target: str = DEFAULT_REDIRECT_TARGET
    upstream: str = "1.1.1.1"
    lock: threading.Lock = field(default_factory=threading.Lock)
    total: int = 0
    redirected: int = 0
    blocked: int = 0
    forwarded: int = 0
    last_domain: str = ""
    last_signal: str = ""
    dns_port: int = 0
    http_port: int = 0
    https_port: int = 0
    _tmpdirs: list = field(default_factory=list)

    def note(self, qname: str, action: str | None = None, signal: str | None = None) -> None:
        with self.lock:
            self.total += 1
            self.last_domain = qname
            if action == "redirect":
                self.redirected += 1
            elif action == "block":
                self.blocked += 1
            elif action == "forward":
                self.forwarded += 1
            if signal:
                self.last_signal = signal

    def stats(self) -> dict:
        with self.lock:
            return {"total": self.total, "redirected": self.redirected,
                    "blocked": self.blocked, "forwarded": self.forwarded,
                    "last_domain": self.last_domain, "last_signal": self.last_signal}


def handle_dns_query(state: PocState, data: bytes) -> bytes | None:
    q = parse_dns_query(data)
    if q is None:
        return None
    sig = signal_of(q.qname)
    if sig:
        state.note(q.qname, signal=sig)
        log(f"DNS handshake signal '{sig}' from {q.qname}")
        return build_dns_empty_response(data, q, 3)  # NXDOMAIN, like firmware

    redirect_url = build_redirect_url(state.redirect_target)
    if redirect_url and domain_matches(q.qname, state.redirect_domains):
        state.note(q.qname, action="redirect")
        log(f"DNS REDIRECT {q.qname}")
        if q.qtype == DNS_TYPE_A:
            target_ip = state.redirect_target.strip() if is_ipv4_literal(state.redirect_target) else state.host_ip
            return build_dns_a_response(data, q, target_ip)
        return build_dns_empty_response(data, q, 0)

    if is_sony_blocked(q.qname):
        state.note(q.qname, action="block")
        log(f"DNS BLOCK {q.qname}")
        return build_dns_empty_response(data, q, 3)

    # Forward upstream
    try:
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.settimeout(3)
        up.sendto(data, (state.upstream, 53))
        reply, _ = up.recvfrom(4096)
        up.close()
        state.note(q.qname, action="forward")
        log(f"DNS FORWARD {q.qname} via {state.upstream}")
        return reply
    except OSError:
        state.note(q.qname)
        log(f"DNS SERVFAIL {q.qname} (upstream {state.upstream} unreachable)")
        return build_dns_empty_response(data, q, 2)


def run_dns_server(state: PocState, bind_ip: str, port: int,
                   stop_event: threading.Event | None = None) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((bind_ip, port))
    except OSError as exc:
        raise PocError(
            f"cannot bind UDP {bind_ip}:{port} ({exc}). Port 53 may need an "
            "elevated terminal on some systems, or another DNS service is using it "
            "— try --dns-port 5353 for a test."
        ) from exc
    state.dns_port = sock.getsockname()[1]
    sock.settimeout(0.5)
    log(f"DNS server listening on UDP {state.dns_port} "
        f"(redirect={state.redirect_domains} -> {state.redirect_target}, upstream={state.upstream})")
    try:
        while stop_event is None or not stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=_dns_reply, args=(state, sock, data, addr), daemon=True).start()
    finally:
        sock.close()


def _dns_reply(state: PocState, sock: socket.socket, data: bytes, addr) -> None:
    reply = handle_dns_query(state, data)
    if reply:
        try:
            sock.sendto(reply, addr)
        except OSError:
            pass


# --------------------------------------------------------------------------
# HTTP / HTTPS status + redirect servers (mirrors web_server.cpp behaviour)
# --------------------------------------------------------------------------

def make_poc_handler():
    class PocHandler(BaseHTTPRequestHandler):
        server_version = "AutoJB4-PoC/1.0"

        def log_message(self, fmt, *args):  # concise access log
            log(f"HTTP {self.requestline.split()[0] if self.requestline else '?'} "
                f"{self.path} Host={self.headers.get('Host', '')}")

        @property
        def state(self) -> PocState:
            return self.server.app_state  # type: ignore[attr-defined]

        def _send(self, code: int, body: bytes = b"", ctype: str = "text/plain", extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self):
            st: PocState = self.state
            path = urlparse(self.path).path
            # Entry4 handshake endpoints (firmware /__autojb4/*)
            for name in ("start", "done", "fail"):
                if path.rstrip("/").endswith(f"/__autojb4/{name}"):
                    st.note(f"http-signal:{name}", signal=name)
                    log(f"HTTP handshake signal '{name}'")
                    return self._send(200, b"ok\n")
            # Sony manuals host -> 302 to exploit host (firmware behaviour)
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip().lower()
            redirect_url = build_redirect_url(st.redirect_target)
            if host and redirect_url and domain_matches(host, st.redirect_domains):
                log(f"HTTP 302 {host}{path} -> {redirect_url}")
                return self._send(302, b"", extra={"Location": redirect_url})
            if path == "/api/status":
                body = json.dumps({
                    "mode": "python-poc", "host_ip": st.host_ip,
                    "dns": st.stats(),
                    "redirect_target": st.redirect_target,
                    "redirect_domains": st.redirect_domains,
                }).encode()
                return self._send(200, body, "application/json")
            if path in ("/", ""):
                d = st.stats()
                html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>AutoJB4 Python PoC</title></head><body>
<h1>AutoJB4 Python PoC</h1>
<p>DNS total={d['total']} redirected={d['redirected']} blocked={d['blocked']} forwarded={d['forwarded']}</p>
<p>Last domain: {d['last_domain'] or '-'} | Last signal: {d['last_signal'] or '-'}</p>
<p>Set your PS4 DNS (primary &amp; secondary) to <b>{st.host_ip}</b>, then open User's Guide.</p>
<p>Control the PS4 from the PC terminal running this script (see poc/README.md).</p>
</body></html>""".encode()
                return self._send(200, html, "text/html; charset=utf-8")
            return self._send(404, b"not found\n")

        def do_POST(self):
            return self._send(501, b"PoC control is via CLI/watch mode, see poc/README.md\n")

    return PocHandler


def _start_http(state: PocState, host: str, port: int, use_tls: bool) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), make_poc_handler())
    server.daemon_threads = True
    server.app_state = state  # type: ignore[attr-defined]
    actual = server.server_address[1]
    if use_tls:
        state.https_port = actual
    else:
        state.http_port = actual
    threading.Thread(target=server.serve_forever, daemon=True).start()
    log(f"{'HTTPS' if use_tls else 'HTTP'} server listening on port {actual}")
    return server


def make_self_signed_pem(names: list[str]) -> tuple[bytes, bytes]:
    """Self-signed cert for the manuals hosts (like firmware kRedirectCert)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False,
                          key_encipherment=True, data_encipherment=False,
                          key_agreement=False, key_cert_sign=False, crl_sign=False,
                          encipher_only=False, decipher_only=False),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def start_https_server(state: PocState, host: str, port: int) -> ThreadingHTTPServer:
    cert_pem, key_pem = make_self_signed_pem(
        ["manuals.playstation.net", "manuals.playstation.com"])
    tmp = tempfile.TemporaryDirectory(prefix="autojb4-poc-")
    state._tmpdirs.append(tmp)
    cert_path = os.path.join(tmp.name, "cert.pem")
    key_path = os.path.join(tmp.name, "key.pem")
    Path(cert_path).write_bytes(cert_pem)
    Path(key_path).write_bytes(key_pem)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert_path, key_path)
    server = ThreadingHTTPServer((host, port), make_poc_handler())
    server.daemon_threads = True
    server.app_state = state  # type: ignore[attr-defined]
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    state.https_port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    log(f"HTTPS server listening on port {state.https_port} "
        "(self-signed cert for manuals.playstation.net/.com)")
    return server


# --------------------------------------------------------------------------
# One-shot session actions and watch daemon (mirrors AutoJbFsm core flow)
# --------------------------------------------------------------------------

def login_with_pin_retry(args, ip: str, port: int, credential: str, public_key_pem: bytes) -> Ps4Session:
    session = Ps4Session(public_key_pem)
    code = session.connect_and_login(ip, port, credential,
                                     pin=args.pin or "", passcode=args.passcode or "")
    log(f"login result {code}: {LOGIN_RESULTS.get(code, 'unknown')}")
    if code in (20, 23) and not args.pin and sys.stdin.isatty():
        session.close()
        pin = input("[poc] Enter the 8-digit PIN shown on the PS4 "
                    "(Settings > Mobile App Connection Settings > Add Device): ").strip()
        if pin:
            session = Ps4Session(public_key_pem)
            code = session.connect_and_login(ip, port, credential, pin=pin,
                                             passcode=args.passcode or "")
            log(f"login retry result {code}: {LOGIN_RESULTS.get(code, 'unknown')}")
    if code != 0:
        session.close()
        raise PocError(f"login failed (code {code}): {LOGIN_RESULTS.get(code, 'unknown')}")
    return session


def run_one_shot(args, ip: str, port: int, credential: str, public_key_pem: bytes) -> int:
    session = login_with_pin_retry(args, ip, port, credential, public_key_pem)
    try:
        if args.boot_title:
            code = session.start_title(args.boot_title, boot2=args.boot2)
            log(f"boot '{args.boot_title}' result {code} ({'OK' if code == 0 else 'failed'})")
            if code != 0:
                return 4
        if args.launch_guide or args.macro or args.key:
            if args.key:
                if args.key.lower() not in REMOTE_OPS:
                    raise PocError(f"unknown remote key {args.key!r}")
                steps = [RemoteStep(op=REMOTE_OPS[args.key.lower()])]
            else:
                steps = parse_remote_macro(args.macro or DEFAULT_MACRO)
            log(f"sending remote sequence ({len(steps)} step(s))")
            session.send_remote_sequence(steps, key_delay_ms=args.rc_key_delay_ms)
            log("remote sequence done")
        if args.press_ps_after_delay_ms:
            log(f"waiting {args.press_ps_after_delay_ms} ms, then pressing PS...")
            session.pump(args.press_ps_after_delay_ms)
            session.send_ps_button()
            log("PS button sent")
        if args.standby:
            code = session.standby()
            log(f"standby result {code} ({'OK' if code == 0 else 'failed'})")
            if code != 0:
                return 4
        return 0
    finally:
        session.bye()


def pick_ps4_ip(args) -> tuple[str, int]:
    if args.ps4_ip:
        return args.ps4_ip, args.ps4_port
    log("no --ps4-ip given, discovering on the LAN (UDP 987)...")
    found = discover(timeout=args.discover_timeout)
    for msg in found:
        log(f"found PS4 {msg.addr} name={msg.host_name!r} status={msg.status_code} "
            f"running-app={msg.running_app_titleid or '-'}")
    if not found:
        raise PocError("no PS4 answered UDP 987 discovery — pass --ps4-ip explicitly")
    first = found[0]
    ip = first.addr.rsplit(":", 1)[0]
    return ip, first.host_request_port or args.ps4_port


def run_watch(args, credential: str, public_key_pem: bytes) -> int:
    """Latched auto-trigger: once per PS4 boot / Rest-Mode wake."""
    log("watch mode: polling PS4 discovery; will launch once per boot/wake (Ctrl+C to stop)")
    latched = False
    try:
        while True:
            try:
                if args.ps4_ip:
                    found = discover(target_ip=args.ps4_ip, timeout=3.0)
                else:
                    found = discover(timeout=3.0)
            except OSError as exc:
                log(f"discovery error: {exc}")
                found = []
            ps4 = next((m for m in found if m.host_type.upper() == "PS4" or m.host_type), None)
            if ps4 is None or ps4.status_code != 200:
                if latched:
                    log("PS4 offline/standby — auto-trigger re-armed")
                latched = False
            elif ps4.running_app_titleid:
                log(f"PS4 busy running {ps4.running_app_titleid} — waiting for home screen")
            elif not latched:
                ip = args.ps4_ip or ps4.addr.rsplit(":", 1)[0]
                port = ps4.host_request_port or args.ps4_port
                log(f"PS4 awake at {ip} (home screen) — triggering launch...")
                latched = True  # latch even on failure, like the firmware FSM
                try:
                    # Reuse one-shot machinery on a shallow copy of args.
                    run_one_shot(args, ip, port, credential, public_key_pem)
                    log("launch sequence finished")
                except PocError as exc:
                    log(f"launch failed (latched until next boot/wake): {exc}")
            time.sleep(args.poll_interval_s)
    except KeyboardInterrupt:
        log("watch stopped")
        return 0


# --------------------------------------------------------------------------
# Loopback self-test against the repo mock PS4 (no real PS4 needed)
# --------------------------------------------------------------------------

def run_loopback_test() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    mock_path = repo_root / "src" / "tests" / "host" / "mock_ps4.py"
    spec = importlib.util.spec_from_file_location("mock_ps4", mock_path)
    assert spec and spec.loader, f"cannot load {mock_path}"
    mock = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mock)

    # --- credential derivation sanity (known SHA-256 vector) ---
    assert derive_credential("12345") == \
        "5994471abb01112afcc18159f6cc74b4f511b99806da59b3caf5a9c173cacfc5", "SHA256 derivation mismatch"
    log("credential derivation OK")

    # --- Sony public key parses (same key the firmware embeds) ---
    sony_pub = serialization.load_pem_public_key(SONY_PUBLIC_KEY_PEM)
    assert sony_pub.key_size == 2048
    log("Sony RSA public key OK (2048-bit)")

    # --- TCP 997 session against mock_ps4.handle_tcp_client ---
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    events: list = []
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def server_thread():
        conn, _ = srv.accept()
        mock.handle_tcp_client(conn, priv, required_pin="", log_events=events)

    t = threading.Thread(target=server_thread, daemon=True)
    t.start()

    session = Ps4Session(pub_pem)
    code = session.connect_and_login("127.0.0.1", port, "c" * 64, pin="")
    assert code == 0, f"loopback login failed code={code}"
    code = session.start_title(BROWSER_TITLE_ID)
    assert code == 0, f"loopback boot failed code={code}"
    steps = parse_remote_macro(DEFAULT_MACRO)
    assert session.send_remote_sequence(steps, key_delay_ms=80), "remote sequence failed"
    code = session.standby()
    assert code == 0, f"loopback standby failed code={code}"
    session.bye()
    t.join(timeout=10)
    srv.close()

    ops = [e[1] for e in events if e[0] == "RemoteControl"]
    assert ("Login", "c" * 64, "") in events, f"Login event missing: {events}"
    assert ("Boot", BROWSER_TITLE_ID) in events, f"Boot event missing: {events}"
    assert ("Standby",) in events, f"Standby event missing: {events}"
    assert ("Bye",) in events, f"Bye event missing: {events}"
    assert ops.count(OP_OPEN_RC) == 1 and ops.count(OP_CLOSE_RC) == 1, f"RC open/close wrong: {ops}"
    assert ops.count(OP_RIGHT) == 10, f"right*10 wrong: {ops}"
    assert ops.count(OP_UP) == 4 and ops.count(OP_LEFT) == 1 and ops.count(OP_ENTER) == 3, f"macro counts wrong: {ops}"
    assert ops.count(OP_KEY_OFF) == 18, f"key_off count wrong: {ops}"
    log(f"TCP 997 loopback session OK (events={events})")

    # --- UDP 987 discovery against a mock responder ---
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp_port = udp.getsockname()[1]

    def udp_thread():
        udp.settimeout(10)
        try:
            data, addr = udp.recvfrom(2048)
            if data.startswith(b"SRCH"):
                rsp = (b"HTTP/1.1 200 Ok\n"
                       b"host-id:1234567890AB\nhost-type:PS4\nhost-name:Mock-PS4\n"
                       b"host-request-port:997\nsystem-version:09000011\n"
                       b"device-discovery-protocol-version:00020020\n")
                udp.sendto(rsp, addr)
        except socket.timeout:
            pass

    tu = threading.Thread(target=udp_thread, daemon=True)
    tu.start()
    found = discover(target_ip="127.0.0.1", port=udp_port, timeout=3.0)
    tu.join(timeout=5)
    udp.close()
    assert found and found[0].host_name == "Mock-PS4" and found[0].status_code == 200, \
        f"discovery failed: {found}"
    log("UDP 987 discovery loopback OK")

    # --- DNS codec + server on loopback ---
    assert is_sony_blocked("fuk01.ps4.update.playstation.net")
    assert not is_sony_blocked("manuals.playstation.net")
    assert domain_matches("manuals.playstation.net", DEFAULT_REDIRECT_DOMAINS)
    assert signal_of("autojb4-done.playstation.net") == "done"
    assert build_redirect_url("e4.alexutzu.pro") == "https://e4.alexutzu.pro/"
    assert build_redirect_url("https://e4.alexutzu.pro/900") == "https://e4.alexutzu.pro/900"
    assert is_ipv4_literal("192.168.1.50") and not is_ipv4_literal("e4.alexutzu.pro")

    state = PocState(host_ip="192.0.2.10", upstream="192.0.2.53")
    stop = threading.Event()
    dns_t = threading.Thread(target=run_dns_server, args=(state, "127.0.0.1", 0, stop), daemon=True)
    dns_t.start()
    for _ in range(100):
        if state.dns_port:
            break
        time.sleep(0.05)
    assert state.dns_port, "DNS server did not start"

    def dns_query(qname: str, qtype: int = 1) -> bytes:
        pkt = bytearray(struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0))
        for label in qname.split("."):
            raw = label.encode()
            pkt.append(len(raw))
            pkt += raw
        pkt.append(0)
        pkt += struct.pack(">HH", qtype, 1)
        cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cli.settimeout(5)
        cli.sendto(bytes(pkt), ("127.0.0.1", state.dns_port))
        data, _ = cli.recvfrom(4096)
        cli.close()
        return data

    rsp = dns_query("manuals.playstation.net")
    ancount = struct.unpack_from(">H", rsp, 6)[0]
    assert ancount == 1 and rsp[-4:] == socket.inet_aton("192.0.2.10"), "manuals.* must redirect to host IP"
    rsp = dns_query("fuk01.ps4.update.playstation.net")
    assert (struct.unpack_from(">H", rsp, 2)[0] & 0xF) == 3, "Sony update domain must be NXDOMAIN-blocked"
    rsp = dns_query("autojb4-done.playstation.net")
    assert (struct.unpack_from(">H", rsp, 2)[0] & 0xF) == 3 and state.stats()["last_signal"] == "done", \
        "handshake signal must be recorded + NXDOMAIN"
    stop.set()
    dns_t.join(timeout=5)
    s = state.stats()
    assert s["redirected"] >= 1 and s["blocked"] >= 1, f"DNS counters wrong: {s}"
    log(f"DNS loopback OK (stats={s})")

    # --- HTTP status/redirect + HTTPS redirect (self-signed) ---
    http_srv = _start_http(state, "127.0.0.1", 0, use_tls=False)
    https_srv = start_https_server(state, "127.0.0.1", 0)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", state.http_port, timeout=5)
        conn.request("GET", "/api/status", headers={"Host": "localhost"})
        resp = conn.getresponse()
        body = json.loads(resp.read().decode())
        assert resp.status == 200 and body["mode"] == "python-poc", body
        conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", state.http_port, timeout=5)
        conn.request("GET", "/", headers={"Host": "manuals.playstation.net"})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 302 and resp.getheader("Location") == DEFAULT_REDIRECT_TARGET, \
            f"expected 302 to exploit host, got {resp.status} {resp.getheader('Location')}"
        conn.close()

        ctx = ssl._create_unverified_context()
        conn = http.client.HTTPSConnection("127.0.0.1", state.https_port, timeout=5, context=ctx)
        conn.request("GET", "/__autojb4/done", headers={"Host": "manuals.playstation.net"})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 200, f"HTTPS handshake endpoint status {resp.status}"
        conn.close()
        log("HTTP/HTTPS redirect + handshake loopback OK")
    finally:
        http_srv.shutdown()
        http_srv.server_close()
        https_srv.shutdown()
        https_srv.server_close()

    log("ALL LOOPBACK TESTS PASSED")
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="AutoJB4 Python PoC — PS4 auto-jailbreak trigger running on a PC (no ESP hardware).",
        epilog=(
            "Examples:\n"
            "  %(prog)s --discover\n"
            "  %(prog)s --ps4-ip 192.168.1.50 --decimal-account-id 8812345678901234 --launch-guide\n"
            "  %(prog)s --ps4-ip 192.168.1.50 --credential <64hex> --pin 12345678 --launch-guide\n"
            "  %(prog)s --watch --credential <64hex> --dns-server --http-port 80 --https-port 443\n"
            "  %(prog)s --capture-credential\n"
            "  %(prog)s --loopback-test\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--discover", action="store_true", help="broadcast SRCH on UDP 987 and list PS4s")
    p.add_argument("--discover-timeout", type=float, default=5.0)
    p.add_argument("--ps4-ip", default="", help="manual PS4 IP (default: first discovered)")
    p.add_argument("--ps4-port", type=int, default=TCP_PORT, help="TCP port (default 997)")
    p.add_argument("--credential", default="", help="64-char hex user-credential "
                   "(or env AUTOJB4_CREDENTIAL)")
    p.add_argument("--decimal-account-id", default="", help="decimal Account ID; SHA-256 derived to credential")
    p.add_argument("--pin", default="", help="8-digit pairing PIN from the PS4")
    p.add_argument("--passcode", default="", help="optional 4-digit PS4 login passcode")
    p.add_argument("--launch-guide", action="store_true", help="navigate Settings > User's Guide via macro")
    p.add_argument("--macro", default="", help="RemoteControl macro spec, e.g. 'up,right*3,enter,wait:600,ps'")
    p.add_argument("--key", default="", help="send a single remote key, e.g. ps, enter, up")
    p.add_argument("--boot-title", default="", help="startTitle mode: boot this Title ID, e.g. NPXS20102")
    p.add_argument("--boot2", action="store_true", help="use Boot2/startTitle2 packet")
    p.add_argument("--standby", action="store_true", help="send PS4 standby command")
    p.add_argument("--press-ps-after-delay-ms", type=int, default=0,
                   help="wait this long after launch, then press PS (exit browser)")
    p.add_argument("--rc-key-delay-ms", type=int, default=80, help="remote key settle delay (default 80)")
    p.add_argument("--wake", action="store_true", help="send WAKEUP (UDP 987) to wake PS4 from Rest Mode")
    p.add_argument("--capture-credential", action="store_true",
                   help="MiM capture: listen on UDP 987 for the Second Screen app credential")
    p.add_argument("--capture-timeout", type=float, default=60.0)
    p.add_argument("--watch", action="store_true",
                   help="daemon: auto-trigger once per PS4 boot/wake (latched)")
    p.add_argument("--poll-interval-s", type=float, default=2.0)
    p.add_argument("--dns-server", action="store_true", help="run the UDP 53 redirect/blocklist DNS server")
    p.add_argument("--dns-port", type=int, default=53)
    p.add_argument("--dns-bind-ip", default="0.0.0.0")
    p.add_argument("--host-ip", default="", help="LAN IP of this PC (PS4 DNS target and redirect A record)")
    p.add_argument("--redirect-target", default=DEFAULT_REDIRECT_TARGET,
                   help="exploit host URL/IP for manuals.* (default: Entry4)")
    p.add_argument("--redirect-domains", default=DEFAULT_REDIRECT_DOMAINS)
    p.add_argument("--upstream", default="1.1.1.1", help="upstream DNS for forwarded queries")
    p.add_argument("--http-port", type=int, default=0, help="status/redirect HTTP port (0=off, e.g. 80)")
    p.add_argument("--https-port", type=int, default=0, help="redirect HTTPS port (0=off, e.g. 443)")
    p.add_argument("--public-key-file", default="",
                   help="override RSA public key PEM (loopback/mock tests ONLY — never for a real PS4)")
    p.add_argument("--loopback-test", action="store_true",
                   help="verify the client against the repo mock PS4 on 127.0.0.1 (no PS4 needed)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.loopback_test:
        return run_loopback_test()

    public_key_pem = SONY_PUBLIC_KEY_PEM
    if args.public_key_file:
        public_key_pem = Path(args.public_key_file).read_bytes()
        log("WARNING: RSA public key override active (test mode only)")

    try:
        if args.capture_credential:
            cred = capture_credential(timeout=args.capture_timeout)
            if cred:
                print(cred)
                return 0
            log("capture timed out without a credential")
            return 3

        credential = resolve_credential(args)

        if args.wake:
            if not credential:
                raise PocError("--wake needs --credential or --decimal-account-id")
            ip, _port = pick_ps4_ip(args)
            send_wakeup(ip, credential)
            log(f"WAKEUP sent to {ip}")
            return 0

        servers: list[ThreadingHTTPServer] = []
        dns_thread: threading.Thread | None = None
        state: PocState | None = None
        if args.dns_server or args.http_port or args.https_port:
            host_ip = args.host_ip or (lan_ip_towards(args.ps4_ip)
                                       if args.ps4_ip else lan_ip_towards("1.1.1.1"))
            state = PocState(host_ip=host_ip, redirect_domains=args.redirect_domains,
                             redirect_target=args.redirect_target, upstream=args.upstream)
            log(f"PC LAN IP for PS4 DNS/redirect: {host_ip} "
                "(set PS4 Primary+Secondary DNS to this IP)")
            if args.http_port:
                servers.append(_start_http(state, "0.0.0.0", args.http_port, use_tls=False))
            if args.https_port:
                servers.append(start_https_server(state, "0.0.0.0", args.https_port))
            if args.dns_server:
                dns_thread = threading.Thread(
                    target=run_dns_server, args=(state, args.dns_bind_ip, args.dns_port), daemon=True)
                dns_thread.start()
                # give bind errors a chance to surface into state.dns_port
                for _ in range(20):
                    if state.dns_port:
                        break
                    time.sleep(0.05)

        if args.watch:
            if not credential:
                raise PocError("--watch needs --credential or --decimal-account-id")
            return run_watch(args, credential, public_key_pem)

        if args.dns_server and not (args.launch_guide or args.macro or args.key
                                    or args.boot_title or args.standby):
            log("DNS/HTTP servers running foreground (Ctrl+C to stop). "
                "Start a one-shot launch in another terminal if needed.")
            try:
                while True:
                    time.sleep(3600)
            except KeyboardInterrupt:
                log("servers stopped")
                if state is not None:
                    log(f"DNS stats: {state.stats()}")
                return 0

        if args.discover and not args.ps4_ip and not (
                args.launch_guide or args.macro or args.key or args.boot_title or args.standby):
            found = discover(target_ip=args.ps4_ip or "255.255.255.255",
                             timeout=args.discover_timeout)
            if not found:
                log("no PS4 responded on UDP 987")
                return 3
            for msg in found:
                log(f"PS4 {msg.addr} name={msg.host_name!r} host-id={msg.host_id} "
                    f"status={msg.status_code} {msg.status_text} "
                    f"running-app={msg.running_app_titleid or '-'} "
                    f"system-version={msg.system_version}")
            return 0

        if not credential:
            raise PocError("one-shot session needs --credential or --decimal-account-id "
                           "(or use --discover / --capture-credential first)")
        ip, port = pick_ps4_ip(args) if not args.ps4_ip else (args.ps4_ip, args.ps4_port)
        return run_one_shot(args, ip, port, credential, public_key_pem)

    except PocError as exc:
        log(f"error: {exc}")
        return 2
    except KeyboardInterrupt:
        log("interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
