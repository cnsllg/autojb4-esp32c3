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
import copy
import ftplib
import hashlib
import http.client
import io
import importlib.util
import ipaddress
import json
import mimetypes
import os
import re
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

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
DEFAULT_MACRO = "up,right*10,left,enter,wait:600,up*10,enter,wait:400,enter"
OLD_DEFAULT_MACRO = "up,right*10,left,enter,wait:600,up*3,enter,wait:400,enter"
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
DEFAULT_REDIRECT_TARGET = "https://cnsllg.github.io/psx"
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


def resolve_credential(args, saved_credential: str = "") -> str | None:
    """Precedence: --decimal-account-id > --credential > env > saved config."""
    if getattr(args, "decimal_account_id", None):
        cred = derive_credential(args.decimal_account_id)
        log(f"derived credential from decimal Account ID: {cred}")
        return cred
    cred = (getattr(args, "credential", None) or os.environ.get("AUTOJB4_CREDENTIAL")
            or saved_credential or "").strip()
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


def send_wake_and_launch(ip: str, credential: str) -> bool:
    """WAKEUP+LAUNCH prep before TCP 997 — mirrors firmware send_wake_and_launch.

    On some PS4s the TCP 997 pairing listener only starts after this prep
    (the official app sends the same messages before connecting).
    """
    if not ip or not credential:
        return False
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(build_ddp_command("WAKEUP", credential), (ip, DDP_PORT))
        sock.sendto(build_ddp_command("LAUNCH", credential), (ip, DDP_PORT))
    except OSError:
        return False
    finally:
        sock.close()
    time.sleep(0.15)
    return True


def build_dummy_standby_response(host_id: str = "1234567890AB",
                                 host_name: str = "AutoJB4",
                                 system_version: str = "09000000") -> bytes:
    """Dummy standby SRCH response — mirrors firmware build_dummy_standby_response."""
    return (
        "HTTP/1.1 620 Server Standby\n"
        f"host-id:{host_id}\n"
        "host-type:PS4\n"
        f"host-name:{host_name}\n"
        f"host-request-port:{TCP_PORT}\n"
        f"system-version:{system_version}\n"
        f"device-discovery-protocol-version:{DDP_VERSION}\n"
    ).encode("utf-8")


def capture_credential(timeout: float = 60.0, port: int = DDP_PORT,
                       host_name: str = "AutoJB4",
                       system_version: str | None = None) -> str | None:
    """MiM capture: advertise a dummy standby PS4 on UDP 987 and capture the
    user-credential from the Second Screen app's WAKEUP (mirrors the firmware
    run_mim_capture and ps4-waker Dummy). The app lists the dummy console,
    the user taps it, and the app sends its credential to this PC.
    """
    if not system_version:
        try:
            found = discover(timeout=2.0)
            system_version = found[0].system_version if found else ""
        except OSError:
            system_version = ""
        if not system_version:
            system_version = "09000000"
    standby_rsp = build_dummy_standby_response(host_name=host_name,
                                               system_version=system_version)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.settimeout(1.0)
    log(f"MiM capture listening on UDP {port} for {timeout:.0f}s, advertising dummy "
        f"console {host_name!r} (standby 620) — open the PS4 Second Screen app on your "
        "phone, sign in, and tap the AutoJB4 console...")
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            text = data.decode("utf-8", "ignore")
            if text.startswith("SRCH"):
                try:
                    sock.sendto(standby_rsp, addr)
                except OSError:
                    pass
                log(f"SRCH from {addr} -> dummy standby response sent")
                continue
            if text.startswith(("WAKEUP", "LAUNCH")):
                m = re.search(r"(?im)^user-credential:\s*([0-9a-fA-F]{64})\s*$", text)
                if m:
                    log(f"captured user-credential from {addr}: {m.group(1).lower()}")
                    return m.group(1).lower()
    finally:
        sock.close()
    return None


def parse_account_dat(data: bytes, username_raw: bytes = b"") -> dict:
    """Parse a PS4 /user/home/<id>/np/account.dat profile record.

    Layout (verified on a VueUser backup-restored profile):
      0x08  account ID (8 bytes, local ID)
      0x10  user-credential (64 lowercase hex chars, ASCII)
    The credential stored here is the one the Second Screen service
    actually looks up — for restored-backup profiles it is NOT derived
    from the local account ID.
    """
    if len(data) < 0x50:
        raise PocError(f"account.dat too small ({len(data)} bytes)")
    cred = data[0x10:0x50].decode("ascii", "ignore").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", cred):
        raise PocError("account.dat credential field is not 64 hex characters")
    return {
        "account_id_hex": data[0x08:0x10].hex(),
        "credential": cred,
        "username": username_raw.split(b"\x00")[0].decode("utf-8", "ignore"),
    }


def fetch_ps4_account_credentials(ip: str, port: int = 2121) -> list[dict]:
    """Read each local user's credential from the PS4 via GoldHEN FTP (ftpsrv).

    Read-only: lists /user/home/<id>, downloads username.dat and
    np/account.dat per user. Requires the GoldHEN FTP server on the PS4
    (anonymous login, default port 2121). token.dat is never read.
    """
    ftp = ftplib.FTP()
    try:
        ftp.connect(ip, port, timeout=10)
        ftp.login("anonymous", "anonymous@")
    except (OSError, ftplib.FTP.error_perm) as exc:
        raise PocError(
            f"cannot connect to GoldHEN FTP at {ip}:{port} ({exc}) — "
            "is ftpsrv running on the PS4?") from exc
    try:
        users = []
        for name, facts in ftp.mlsd("/user/home"):
            if facts.get("type") != "dir" or name in (".", ".."):
                continue
            try:
                ubuf = io.BytesIO()
                ftp.retrbinary(f"RETR /user/home/{name}/username.dat", ubuf.write)
                abuf = io.BytesIO()
                ftp.retrbinary(f"RETR /user/home/{name}/np/account.dat", abuf.write)
                info = parse_account_dat(abuf.getvalue(), ubuf.getvalue())
            except Exception:
                continue
            info["user_dir"] = name
            users.append(info)
        return users
    finally:
        try:
            ftp.quit()
        except Exception:
            pass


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
        self.used_pin: str = ""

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
                          pin: str = "", passcode: str = "",
                          system_companion: bool = True) -> int:
        self.used_pin = pin
        self.connected_at = time.monotonic()
        def _connect_once() -> socket.socket:
            sock = socket.create_connection((ip, port), timeout=5)
            sock.settimeout(5)
            return sock

        try:
            send_wake_and_launch(ip, credential)  # firmware prep; opens 997 listener
            try:
                self.sock = _connect_once()
            except ConnectionRefusedError:
                # Listener may need a moment after the prep; trigger again + retry.
                log(f"TCP {port} refused; re-sending WAKEUP/LAUNCH prep and retrying...")
                send_wake_and_launch(ip, credential)
                time.sleep(1.0)
                self.sock = _connect_once()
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
            return self.login_attempt(credential, pin=pin, passcode=passcode,
                                      system_companion=system_companion)
        except OSError as exc:
            raise PocError(f"Login exchange failed: {exc}") from exc

    def login_attempt(self, credential: str, pin: str = "", passcode: str = "",
                      system_companion: bool = True) -> int:
        """Send one Login packet on the existing encrypted connection.

        Firmware default is SystemCompanion (info 0x0200, required for
        NPXS20102); 0x0201 is the Second Screen (mobile app) context.
        The PIN must come from the matching Add Device screen, and on
        real PS4s it appears to be bound to this connection/session:
        retrying the PIN on the SAME connection works where a fresh
        connection with the same PIN is rejected as unmatched.
        """
        self.used_pin = pin
        info_magic = 0x00000200 if system_companion else 0x00000201
        self._send_encrypted(build_login(credential, pin=pin, passcode=passcode,
                                         info_magic=info_magic))
        code = self.wait_for_result(PT_LOGIN_RESULT, timeout=10.0)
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

    def send_remote_sequence(self, steps: list[RemoteStep], key_delay_ms: int = 80,
                             transition_delay_ms: int = 200) -> bool:
        # PS4 ignores OPEN_RC if sent <1500 ms after TCP connect.
        since_connect_ms = (time.monotonic() - self.connected_at) * 1000
        if since_connect_ms < 1500:
            self.pump(int(1500 - since_connect_ms))
        self._send_encrypted(build_remote_control(OP_OPEN_RC))
        self.pump(120)
        seen_first_key = False
        prev_op: int | None = None
        for step in steps:
            if step.is_wait:
                self.pump(step.wait_ms)
                prev_op = None  # explicit wait already covers any transition
                continue
            # Pause only when the button *changes* (e.g. right -> left) so
            # XMB focus can move; same-button repeats stay fast.
            if prev_op is not None and step.op != prev_op and transition_delay_ms > 0:
                log(f"remote: transition pause {transition_delay_ms}ms")
                self.pump(transition_delay_ms)
            is_initial_up = (not seen_first_key and step.op == OP_UP)
            seen_first_key = True
            press_ms, settle_ms = step_timing(step.op, is_initial_up, key_delay_ms)
            log(f"remote: {OP_NAMES.get(step.op, step.op)}")
            self._send_encrypted(build_remote_control(step.op))
            self.pump(press_ms)
            self._send_encrypted(build_remote_control(OP_KEY_OFF))
            self.pump(settle_ms)
            prev_op = step.op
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


def resolve_exploit_root(value: str) -> Path | None:
    """Static exploit root to serve from the PoC HTTP/HTTPS servers.

    Empty value auto-detects the sibling psx project (../psx/public
    relative to this repo). "none" disables static serving.
    """
    if value and value.strip().lower() == "none":
        return None
    if value and value.strip():
        p = Path(value).expanduser()
        return p if p.is_dir() else None
    candidate = Path(__file__).resolve().parent.parent.parent / "psx" / "public"
    return candidate if candidate.is_dir() else None


@dataclass
class PocState:
    host_ip: str = "127.0.0.1"
    static_root: Path | None = None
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

        def _serve_static(self, st: PocState, path: str) -> bool:
            """Serve exploit static files (e.g. ../psx/public) for non-manuals hosts.

            Mirrors psx host.py headers (no-store) so the PS4 AppCache
            manifest revalidates instead of stalling on a cached copy.
            """
            root = getattr(st, "static_root", None)
            if root is None:
                return False
            rel = unquote(path).lstrip("/")
            if rel in ("", "."):
                rel = "index.html"
            root_resolved = Path(root).resolve()
            candidate = (root_resolved / rel).resolve()
            try:
                candidate.relative_to(root_resolved)
            except ValueError:
                self._send(404, b"not found\n")
                return True
            if not candidate.is_file():
                return False
            data = candidate.read_bytes()
            if candidate.name == "cache.manifest":
                ctype = "text/cache-manifest"
            elif candidate.suffix.lower() == ".bin":
                ctype = "application/octet-stream"
            else:
                ctype = mimetypes.guess_type(str(candidate))[0] or "application/octet-stream"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            self.send_header("Pragma", "no-cache")
            self.send_header("Expires", "0")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass
            log(f"HTTP STATIC {path} -> {candidate.name} ({len(data)} bytes)")
            return True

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
            # Any other host (e.g. this PC's IP after the redirect): serve the
            # exploit static files (../psx/public) when configured.
            if self._serve_static(st, path):
                return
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
            # psx debug-log collector (mirrors ../psx/host.py /__debug/log)
            if urlparse(self.path).path == "/__debug/log":
                try:
                    length = int(self.headers.get("Content-Length", 0))
                except (TypeError, ValueError):
                    length = 0
                body = self.rfile.read(length) if 0 < length <= 65536 else b""
                try:
                    entries = json.loads(body.decode("utf-8", "replace") or "[]")
                except Exception:
                    entries = []
                if isinstance(entries, dict):
                    entries = [entries]
                if isinstance(entries, list):
                    for entry in entries:
                        if isinstance(entry, dict):
                            log(f"CLIENT-LOG [{str(entry.get('level','info')).upper()}] "
                                f"({entry.get('source','client')}) {entry.get('message', entry.get('msg',''))}")
                return self._send(200, b'{"ok": true}', "application/json")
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
    _companion = getattr(args, "system_companion", True)
    code = session.connect_and_login(ip, port, credential,
                                     pin=args.pin or "", passcode=args.passcode or "",
                                     system_companion=_companion)
    log(f"login result {code}: {LOGIN_RESULTS.get(code, 'unknown')}")
    # Retry the PIN on the SAME TCP connection (session-bound pairing code):
    # prompt, then send another Login packet without reconnecting.
    _attempts = 0
    while code in (20, 23) and sys.stdin.isatty() and _attempts < 3:
        _where = ("Settings > Remote Play Connection Settings > Add Device"
                  if _companion else
                  "Settings > Mobile App Connection Settings > Add Device")
        pin = input(f"[poc] Enter the 8-digit PIN currently shown on the PS4 "
                    f"({_where}): ").strip()
        if not pin:
            break
        _attempts += 1
        args.pin = pin  # remember for later launches / watch re-triggers
        try:
            code = session.login_attempt(credential, pin=pin,
                                         passcode=args.passcode or "",
                                         system_companion=_companion)
        except OSError as exc:
            session.close()
            raise PocError(f"Login exchange failed: {exc}") from exc
        log(f"login retry result {code}: {LOGIN_RESULTS.get(code, 'unknown')} "
            f"(same connection, attempt {_attempts})")
    if code != 0:
        session.close()
        raise PocError(f"login failed (code {code}): {LOGIN_RESULTS.get(code, 'unknown')}")
    return session


def run_one_shot(args, ip: str, port: int, credential: str, public_key_pem: bytes) -> int:
    session = login_with_pin_retry(args, ip, port, credential, public_key_pem)
    args.used_pin = session.used_pin  # PIN that logged in OK (for persistence)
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
            session.send_remote_sequence(
                steps, key_delay_ms=args.rc_key_delay_ms,
                transition_delay_ms=getattr(args, "key_transition_delay_ms", 200))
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


def pick_ps4_ip(args, store=None) -> tuple[str, int]:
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
    if store is not None:
        store.cfg.ps4_ip = ip
        store.cfg.ps4_name = first.host_name
        store.cfg.ps4_host_id = first.host_id
        store.save()
        log(f"saved PS4 {first.host_name or ip} ({ip}) to config")
    return ip, first.host_request_port or args.ps4_port


def wait_for_title_running(ip: str, title_id: str, timeout: float = 10.0) -> bool:
    """Poll discovery until running-app-titleid matches, or timeout.

    Boot/Boot2 result codes alone are not proof a title foregrounded
    (built-in system titles ack Boot2 without opening), so spawn-based
    launch modes verify through discovery instead.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            found = discover(target_ip=ip, timeout=1.0)
        except OSError:
            found = []
        if any(m.running_app_titleid == title_id for m in found):
            return True
        time.sleep(0.3)
    return False


def _watch_launch_once(args, ip: str, port: int, credential: str,
                       public_key_pem: bytes) -> int:
    """One watch trigger.

    Preferred path: open the browser directly via startTitle (NPXS20102)
    — no blind XMB menu clicks, independent of firmware UI layout or
    language. If the direct Boot is rejected, fall back to the
    configured launch (User's Guide macro / start_title) on a fresh
    login, so the proven macro path remains the safety net.

    In vue_app launch mode the primary path is spawning the Vue app
    (CUSA00960, a regular user title like LAPY20003 homebrew, which
    Boot2 foregrounds reliably — unlike built-in NPXS system titles),
    verified via discovery running-app, with the macro as fallback.
    """
    if getattr(args, "launch_mode", "") == "vue_app":
        vue = copy.copy(args)
        vue.boot_title = "CUSA00960"
        vue.boot2 = True
        vue.launch_guide = False
        vue.macro = ""
        vue.key = ""
        vue.standby = False
        log("watch: spawning Vue app CUSA00960 (VueAfterFree) via Boot2...")
        try:
            rc = run_one_shot(vue, ip, port, credential, public_key_pem)
        except PocError as exc:
            log(f"Vue spawn failed ({exc}); falling back to User's Guide macro...")
            rc = 4
        args.used_pin = getattr(vue, "used_pin", "") or getattr(args, "used_pin", "")
        if rc == 0 and wait_for_title_running(
                ip, "CUSA00960",
                timeout=float(getattr(args, "vue_verify_timeout_s", 10.0))):
            log("Vue app running (verified via discovery)")
            return 0
        log("Vue spawn not verified; falling back to User's Guide macro...")
        fb = copy.copy(args)
        fb.launch_guide = True
        fb.macro = getattr(args, "rc_macro", DEFAULT_MACRO)
        fb.boot_title = ""
        fb.key = ""
        fb.standby = False
        rc = run_one_shot(fb, ip, port, credential, public_key_pem)
        args.used_pin = getattr(fb, "used_pin", "") or args.used_pin
        return rc
    if getattr(args, "watch_direct_browser", False):
        direct = copy.copy(args)
        direct.boot_title = getattr(args, "boot_title", "") or BROWSER_TITLE_ID
        direct.launch_guide = False
        direct.macro = ""
        direct.key = ""
        direct.standby = False
        log(f"watch: opening browser directly via startTitle {direct.boot_title} "
            f"(boot2={getattr(direct, 'boot2', False)})...")
        try:
            rc = run_one_shot(direct, ip, port, credential, public_key_pem)
        except PocError as exc:
            log(f"direct browser open failed ({exc}); falling back to configured launch...")
            rc = 4
        args.used_pin = getattr(direct, "used_pin", "") or getattr(args, "used_pin", "")
        if rc == 0:
            log("direct browser open succeeded (no menu clicks)")
            return 0
        log("direct browser open rejected; falling back to configured launch (macro)...")
    return run_one_shot(args, ip, port, credential, public_key_pem)


def run_watch(args, credential: str, public_key_pem: bytes, store=None) -> int:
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
                if store is not None and store.cfg.ps4_ip != ip:
                    store.cfg.ps4_ip = ip
                    store.cfg.ps4_name = ps4.host_name
                    store.cfg.ps4_host_id = ps4.host_id
                    args.ps4_ip = ip
                    store.save()
                log(f"PS4 awake at {ip} (home screen) — triggering launch...")
                latched = True  # latch even on failure, like the firmware FSM
                try:
                    _watch_launch_once(args, ip, port, credential, public_key_pem)
                    if store is not None:
                        store.cfg.paired = True
                        if getattr(args, "used_pin", ""):
                            store.cfg.pin = args.used_pin
                        store.save()
                    log("launch sequence finished")
                except PocError as exc:
                    log(f"launch failed (latched until next boot/wake): {exc}")
            time.sleep(args.poll_interval_s)
    except KeyboardInterrupt:
        log("watch stopped")
        return 0


# --------------------------------------------------------------------------
# Persistent config (PC equivalent of the firmware NVS ConfigStore)
# --------------------------------------------------------------------------
# Saved automatically whenever discovery finds a PS4, a credential is
# set/derived/captured, a pairing login succeeds, or a setting changes —
# so repeat runs need no manual arguments (like the ESP32 firmware).

@dataclass
class PocConfig:
    ps4_ip: str = ""
    ps4_name: str = ""
    ps4_host_id: str = ""
    credential: str = ""
    pin: str = ""
    passcode: str = ""
    paired: bool = False
    system_companion: bool = True  # firmware default (info 0x0200, required for NPXS20102)
    launch_mode: str = "users_guide"  # "users_guide" | "start_title" | "vue_app"
    title_id: str = BROWSER_TITLE_ID
    rc_macro: str = DEFAULT_MACRO
    rc_key_delay_ms: int = 80
    key_transition_delay_ms: int = 200  # extra pause only when the button changes
    press_ps_after_ms: int = 0  # 0 = off
    use_boot2: bool = False  # startTitle2 (Boot2) instead of Boot for title launches
    # Watch opens browser via startTitle first (macro fallback). Default OFF:
    # on FW 11.00 Boot2 returns OK but does not foreground the browser app;
    # the User's Guide macro is the proven path there. Keep as an opt-in.
    watch_direct_browser: bool = False
    poll_interval_s: float = 2.0
    dns_enabled: bool = True
    dns_port: int = 53
    http_port: int = 80  # 0 = off
    https_port: int = 443  # 0 = off
    redirect_domains: str = DEFAULT_REDIRECT_DOMAINS
    redirect_target: str = DEFAULT_REDIRECT_TARGET
    exploit_root: str = ""  # empty = auto-detect ../psx/public; "none" = off
    upstream: str = "1.1.1.1"
    host_ip: str = ""  # empty = auto-detect this PC's LAN IP

    @classmethod
    def from_dict(cls, data) -> "PocConfig":
        cfg = cls()
        if not isinstance(data, dict):
            return cfg
        for key, value in data.items():
            if key not in cfg.__dict__:
                continue
            default = cfg.__dict__[key]
            try:
                if isinstance(default, bool):
                    setattr(cfg, key, bool(value))
                elif isinstance(default, int):
                    setattr(cfg, key, int(value))
                elif isinstance(default, float):
                    setattr(cfg, key, float(value))
                elif isinstance(default, str):
                    setattr(cfg, key, str(value))
            except (TypeError, ValueError):
                continue
        # Migrate the previous built-in default macro (up*3) to the current
        # one (up*10) so a stale saved config cannot mask the new default.
        if cfg.rc_macro == OLD_DEFAULT_MACRO:
            cfg.rc_macro = DEFAULT_MACRO
        return cfg


def default_config_path() -> Path:
    env = os.environ.get("AUTOJB4_POC_CONFIG", "")
    if env:
        return Path(env).expanduser()
    return Path(__file__).resolve().with_name("autojb4_poc.json")


class PocConfigStore:
    """JSON file store; save() is atomic (tmp file + replace)."""

    def __init__(self, path):
        self.path = Path(path)
        self.cfg = PocConfig()
        self.load()

    def load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.cfg = PocConfig.from_dict(data)
        except (OSError, ValueError) as exc:
            log(f"warning: could not read config {self.path} ({exc}); using defaults")

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(asdict(self.cfg), indent=2, sort_keys=True) + "\n",
                       encoding="utf-8")
        os.replace(tmp, self.path)

    def reset(self) -> None:
        # Keep object identity so interactive closures stay valid.
        self.cfg.__dict__.update(PocConfig().__dict__)
        try:
            self.path.unlink()
        except OSError:
            pass


def mask_secret(value: str) -> str:
    if not value:
        return "(not set)"
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:8]}...{value[-4:]}"


def cfg_to_args(cfg: PocConfig, **overrides) -> argparse.Namespace:
    """Build the args namespace the session/watch machinery expects."""
    ns = argparse.Namespace(
        ps4_ip=cfg.ps4_ip, ps4_port=TCP_PORT,
        pin=cfg.pin, passcode=cfg.passcode, used_pin="",
        system_companion=cfg.system_companion,
        launch_mode=cfg.launch_mode,
        rc_macro=cfg.rc_macro,
        boot_title=(cfg.title_id if cfg.launch_mode == "start_title"
                    else "CUSA00960" if cfg.launch_mode == "vue_app" else ""),
        boot2=True if cfg.launch_mode == "vue_app" else cfg.use_boot2,
        watch_direct_browser=cfg.watch_direct_browser,
        launch_guide=cfg.launch_mode == "users_guide",
        macro=cfg.rc_macro if cfg.launch_mode == "users_guide" else "",
        key="", standby=False,
        press_ps_after_delay_ms=cfg.press_ps_after_ms,
        rc_key_delay_ms=cfg.rc_key_delay_ms,
        key_transition_delay_ms=cfg.key_transition_delay_ms,
        poll_interval_s=cfg.poll_interval_s, discover_timeout=5.0,
    )
    for key, value in overrides.items():
        setattr(ns, key, value)
    return ns


# --------------------------------------------------------------------------
# Interactive menu (numbered, like a PC equivalent of the setup portal)
# --------------------------------------------------------------------------

class _MenuBack(Exception):
    """User pressed Ctrl+C / EOF, or chose 'back'."""


def _prompt(text: str) -> str:
    try:
        return input(text).strip()
    except (EOFError, KeyboardInterrupt) as exc:
        raise _MenuBack() from exc


def _ask(label: str, current: str = "") -> str:
    raw = _prompt(f"{label} [{current}]: " if current else f"{label}: ")
    return raw if raw else str(current)


def _ask_int(label: str, current: int, lo: int, hi: int) -> int:
    for _ in range(5):
        raw = _prompt(f"{label} [{current}] ({lo}-{hi}): ")
        if raw == "":
            return current
        try:
            value = int(raw)
        except ValueError:
            print(f"  ! not a number: {raw!r}")
            continue
        if lo <= value <= hi:
            return value
        print(f"  ! out of range ({lo}-{hi})")
    raise _MenuBack()


def _ask_bool(label: str, current: bool) -> bool:
    hint = "y" if current else "n"
    for _ in range(5):
        raw = _prompt(f"{label} ({hint}/Y/N): ").lower()
        if raw in ("", hint):
            return current
        if raw in ("y", "yes"):
            return True
        if raw in ("n", "no"):
            return False
        print("  ! answer y or n")
    raise _MenuBack()


def _valid_ipv4_or_empty(value: str) -> bool:
    if value == "":
        return True
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def run_interactive(store: PocConfigStore, public_key_pem: bytes) -> int:
    cfg = store.cfg  # identity preserved across reset()
    print("=" * 64)
    print("AutoJB4 Python PoC - interactive menu (runs on this PC, no ESP)")
    print(f"Config file: {store.path} (saved automatically)")
    print("=" * 64)

    # -- reusable actions ---------------------------------------------------
    def save_and_report(what: str) -> None:
        store.save()
        print(f"  [saved] {what}")

    def act_discover() -> None:
        print("Discovering PS4 (UDP 987 broadcast, 5s)...")
        found = discover(timeout=5.0)
        if not found:
            print("  ! No PS4 answered. Check PS4 is on/same LAN, then try again.")
            return
        for i, msg in enumerate(found, 1):
            ip = msg.addr.rsplit(":", 1)[0]
            print(f"  {i}. {msg.host_name or '(unknown)'}  {ip}  status={msg.status_code} "
                  f"running-app={msg.running_app_titleid or '-'}")
        chosen = found[0]
        if len(found) > 1:
            pick = _prompt(f"Select PS4 number [1]: ")
            if pick.isdigit() and 1 <= int(pick) <= len(found):
                chosen = found[int(pick) - 1]
        ip = chosen.addr.rsplit(":", 1)[0]
        if cfg.ps4_ip != ip:
            cfg.paired = False
        cfg.ps4_ip, cfg.ps4_name, cfg.ps4_host_id = ip, chosen.host_name, chosen.host_id
        save_and_report(f"PS4 {chosen.host_name or ip} at {ip}")

    def ensure_ip() -> str:
        if not cfg.ps4_ip:
            print("No PS4 IP saved yet - discovering first:")
            act_discover()
        if not cfg.ps4_ip:
            ip = _ask("Enter PS4 IP manually")
            if not _valid_ipv4_or_empty(ip) or not ip:
                raise PocError("valid PS4 IPv4 address required")
            cfg.ps4_ip = ip
            save_and_report(f"PS4 IP {ip}")
        return cfg.ps4_ip

    def act_credential_setup() -> None:
        while True:
            print("\n-- Credential setup --")
            print(f"  current: {mask_secret(cfg.credential)}")
            print("  1. Paste 64-char hex user-credential")
            print("  2. Decimal Account ID (auto-hashes to SHA-256)")
            print("  3. Capture via MiM (PS4 Second Screen app, UDP 987, 60s)")
            print("  4. Import from PS4 account.dat via FTP (GoldHEN ftpsrv, port 2121)")
            print("  0. Back")
            choice = _prompt("Select: ")
            if choice == "1":
                cred = _prompt("Paste 64-char hex credential: ")
                if re.fullmatch(r"[0-9a-fA-F]{64}", cred):
                    cfg.credential = cred.lower()
                    cfg.paired = False
                    save_and_report("credential")
                else:
                    print("  ! Must be exactly 64 hex characters.")
            elif choice == "2":
                dec = _prompt("Enter decimal Account ID: ")
                try:
                    cfg.credential = derive_credential(dec)
                    cfg.paired = False
                    save_and_report(f"credential derived from decimal ID ({mask_secret(cfg.credential)})")
                except PocError as exc:
                    print(f"  ! {exc}")
            elif choice == "3":
                cred = capture_credential(timeout=60.0)
                if cred:
                    cfg.credential = cred
                    cfg.paired = False
                    save_and_report("captured credential")
                else:
                    print("  ! Capture timed out.")
            elif choice == "4":
                ip = cfg.ps4_ip or _ask("PS4 IP (GoldHEN FTP)")
                print(f"Connecting to FTP at {ip}:2121 (anonymous, read-only)...")
                users = fetch_ps4_account_credentials(ip)
                if not users:
                    print("  ! No np/account.dat found for any local user.")
                else:
                    for i, u in enumerate(users, 1):
                        print(f"  {i}. {u['username'] or u['user_dir']} "
                              f"(dir {u['user_dir']}, account {u['account_id_hex']}, "
                              f"credential {mask_secret(u['credential'])})")
                    chosen = users[0]
                    if len(users) > 1:
                        pick = _prompt(f"Select user number [1]: ")
                        if pick.isdigit() and 1 <= int(pick) <= len(users):
                            chosen = users[int(pick) - 1]
                    cfg.credential = chosen["credential"]
                    cfg.paired = False
                    save_and_report(
                        f"credential imported from account.dat ({chosen['username'] or chosen['user_dir']})")
            elif choice in ("0", ""):
                return
            else:
                print("  ! Unknown choice.")

    def ensure_credential() -> str:
        if not cfg.credential:
            print("No credential saved yet - opening credential setup:")
            act_credential_setup()
        if not cfg.credential:
            raise PocError("credential required (menu 3)")
        return cfg.credential

    def run_action(label: str, **overrides) -> None:
        ip = ensure_ip()
        cred = ensure_credential()
        ns = cfg_to_args(cfg, **overrides)
        print(f"{label} -> PS4 at {ip} ...")
        rc = run_one_shot(ns, ip, TCP_PORT, cred, public_key_pem)
        # Login succeeded (used_pin is set before any action runs).
        cfg.paired = True
        if getattr(ns, "used_pin", ""):
            cfg.pin = ns.used_pin
        save_and_report("pairing state" + (" + PIN" if getattr(ns, "used_pin", "") else ""))
        print(f"  [done] {label} (exit={rc})" if rc == 0 else f"  ! {label} finished with exit={rc}")

    def start_servers_from_cfg():
        host_ip = cfg.host_ip or lan_ip_towards(cfg.ps4_ip or cfg.upstream or "1.1.1.1")
        state = PocState(host_ip=host_ip, redirect_domains=cfg.redirect_domains,
                         redirect_target=cfg.redirect_target, upstream=cfg.upstream,
                         static_root=resolve_exploit_root(cfg.exploit_root))
        print(f"PC LAN IP for PS4 DNS/redirect: {host_ip} "
              "(set PS4 Primary+Secondary DNS to this IP)")
        if state.static_root:
            print(f"Serving exploit static root: {state.static_root}")
        servers = []
        if cfg.http_port:
            servers.append(_start_http(state, "0.0.0.0", cfg.http_port, use_tls=False))
        if cfg.https_port:
            servers.append(start_https_server(state, "0.0.0.0", cfg.https_port))
        return state, servers

    def stop_servers(servers) -> None:
        for srv in servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass

    def act_dns_foreground() -> None:
        state, servers = start_servers_from_cfg()
        try:
            if cfg.dns_enabled:
                print("DNS server running in foreground - Ctrl+C returns to menu.")
                run_dns_server(state, "0.0.0.0", cfg.dns_port)
            else:
                print("DNS disabled in settings; HTTP/HTTPS servers running. "
                      "Press Enter to stop them.")
                _prompt("")
        finally:
            stop_servers(servers)
        print(f"  DNS stats: {state.stats()}")

    def act_watch() -> None:
        cred = ensure_credential()
        state, servers = start_servers_from_cfg()
        dns_thread = None
        stop = threading.Event()
        try:
            if cfg.dns_enabled:
                dns_thread = threading.Thread(
                    target=run_dns_server, args=(state, "0.0.0.0", cfg.dns_port, stop),
                    daemon=True)
                dns_thread.start()
                for _ in range(20):
                    if state.dns_port:
                        break
                    time.sleep(0.05)
            ns = cfg_to_args(cfg)
            run_watch(ns, cred, public_key_pem, store)
        finally:
            stop.set()
            stop_servers(servers)
        print(f"  DNS stats: {state.stats()}")

    def act_settings() -> None:
        while True:
            print("\n-- Settings (saved automatically) --")
            print(f"  1. Launch mode          [{cfg.launch_mode}]")
            print(f"  2. Title ID             [{cfg.title_id}]")
            print(f"  3. Remote macro         [{cfg.rc_macro}]")
            print(f"  4. Remote key delay ms  [{cfg.rc_key_delay_ms}]")
            print(f"  5. Press PS after ms    [{cfg.press_ps_after_ms or 'off'}]")
            print(f"  6. PS4 passcode         [{'*' * len(cfg.passcode) if cfg.passcode else '(not set)'}]")
            print(f"  7. DNS                  [enabled={cfg.dns_enabled} target={cfg.redirect_target} "
                  f"domains={cfg.redirect_domains} upstream={cfg.upstream}]")
            print(f"  8. Server ports         [dns={cfg.dns_port} http={cfg.http_port or 'off'} "
                  f"https={cfg.https_port or 'off'}]")
            print(f"  9. PC host IP override  [{cfg.host_ip or 'auto-detect'}]")
            print(f" 10. SystemCompanion     [{'on (0x0200)' if cfg.system_companion else 'off (0x0201)'}]")
            print(f" 11. Watch direct browser [{cfg.watch_direct_browser}]")
            print(f" 12. Boot2 (startTitle2)  [{cfg.use_boot2}]")
            print(f" 13. Exploit static root  [{cfg.exploit_root or 'auto (../psx/public)'}]")
            print(f" 14. Key transition pause [{cfg.key_transition_delay_ms} ms]")
            print("  0. Back")
            choice = _prompt("Select: ")
            if choice == "1":
                pick = _prompt("Launch mode: 1=User's Guide macro, 2=startTitle, "
                               "3=VueAfterFree app (spawn CUSA00960) [1]: ")
                cfg.launch_mode = ("vue_app" if pick == "3"
                                   else "start_title" if pick == "2" else "users_guide")
                save_and_report("launch mode")
            elif choice == "2":
                cfg.title_id = _ask("Title ID", cfg.title_id).strip().upper() or cfg.title_id
                save_and_report("title ID")
            elif choice == "3":
                macro = _ask("Remote macro", cfg.rc_macro)
                try:
                    parse_remote_macro(macro)
                    cfg.rc_macro = macro
                    save_and_report("remote macro")
                except PocError as exc:
                    print(f"  ! invalid macro ({exc}); unchanged")
            elif choice == "4":
                cfg.rc_key_delay_ms = _ask_int("Remote key delay ms", cfg.rc_key_delay_ms, 0, 5000)
                save_and_report("key delay")
            elif choice == "5":
                cfg.press_ps_after_ms = _ask_int(
                    "Press PS after launch (ms, 0=off)", cfg.press_ps_after_ms, 0, 120000)
                save_and_report("press-PS delay")
            elif choice == "6":
                raw = _prompt("PS4 passcode (4 digits, 'clear' to remove, blank=keep): ")
                if raw.lower() == "clear":
                    cfg.passcode = ""
                    save_and_report("passcode cleared")
                elif raw:
                    if re.fullmatch(r"\d{4}", raw):
                        cfg.passcode = raw
                        save_and_report("passcode")
                    else:
                        print("  ! Passcode must be exactly 4 digits.")
            elif choice == "7":
                cfg.dns_enabled = _ask_bool("DNS redirect server enabled?", cfg.dns_enabled)
                cfg.redirect_target = _ask("Redirect target (URL/IP)", cfg.redirect_target)
                cfg.redirect_domains = _ask("Redirect domains (comma-separated)", cfg.redirect_domains)
                cfg.upstream = _ask("Upstream DNS", cfg.upstream)
                save_and_report("DNS settings")
            elif choice == "8":
                cfg.dns_port = _ask_int("DNS UDP port", cfg.dns_port, 1, 65535)
                cfg.http_port = _ask_int("HTTP port (0=off)", cfg.http_port, 0, 65535)
                cfg.https_port = _ask_int("HTTPS port (0=off)", cfg.https_port, 0, 65535)
                save_and_report("server ports")
            elif choice == "9":
                value = _ask("PC host IP override (blank=auto-detect)", cfg.host_ip)
                if _valid_ipv4_or_empty(value):
                    cfg.host_ip = value
                    save_and_report("host IP override")
                else:
                    print("  ! Not a valid IPv4 address; unchanged.")
            elif choice == "10":
                cfg.system_companion = _ask_bool(
                    "Use SystemCompanion 0x0200 (PIN from Remote Play Add Device)? "
                    "Off = 0x0201 (PIN from Mobile App Add Device)",
                    cfg.system_companion)
                cfg.paired = False
                save_and_report("companion mode")
            elif choice == "11":
                cfg.watch_direct_browser = _ask_bool(
                    "Watch opens browser directly via startTitle NPXS20102 "
                    "(no menu clicks, macro fallback on failure)?",
                    cfg.watch_direct_browser)
                save_and_report("watch direct browser")
            elif choice == "12":
                cfg.use_boot2 = _ask_bool("Use Boot2/startTitle2 packet for title launches?",
                                          cfg.use_boot2)
                save_and_report("Boot2 mode")
            elif choice == "13":
                _v = _ask("Exploit static root ('auto' = ../psx/public, 'none' = off)",
                          cfg.exploit_root or "auto")
                cfg.exploit_root = "" if _v.strip().lower() == "auto" else _v.strip()
                save_and_report("exploit static root")
            elif choice == "14":
                cfg.key_transition_delay_ms = _ask_int(
                    "Pause when button changes (ms, 0=off)",
                    cfg.key_transition_delay_ms, 0, 5000)
                save_and_report("key transition delay")
            elif choice in ("0", ""):
                return
            else:
                print("  ! Unknown choice.")

    def act_show_config() -> None:
        print("\n-- Saved configuration --")
        print(f"  config file : {store.path}")
        print(f"  PS4 IP      : {cfg.ps4_ip or '(not set)'}  name={cfg.ps4_name or '-'}")
        print(f"  credential  : {mask_secret(cfg.credential)}")
        print(f"  PIN         : {'*' * len(cfg.pin) if cfg.pin else '(not set)'}")
        print(f"  passcode    : {'*' * len(cfg.passcode) if cfg.passcode else '(not set)'}")
        print(f"  paired      : {cfg.paired}")
        print(f"  companion   : {'SystemCompanion 0x0200 (Remote Play PIN)' if cfg.system_companion else 'SecondScreen 0x0201 (Mobile App PIN)'}")
        print(f"  watch       : direct-browser={cfg.watch_direct_browser} boot2={cfg.use_boot2}")
        print(f"  launch      : mode={cfg.launch_mode} title={cfg.title_id} macro={cfg.rc_macro}")
        print(f"  key delay   : {cfg.rc_key_delay_ms} ms (transition +{cfg.key_transition_delay_ms} ms) | press-PS-after: {cfg.press_ps_after_ms or 'off'}")
        print(f"  DNS         : enabled={cfg.dns_enabled} port={cfg.dns_port} upstream={cfg.upstream}")
        print(f"  redirect    : {cfg.redirect_domains} -> {cfg.redirect_target}")
        print(f"  exploit root: {cfg.exploit_root or 'auto (../psx/public)'}")
        print(f"  servers     : http={cfg.http_port or 'off'} https={cfg.https_port or 'off'} "
              f"host-ip={cfg.host_ip or 'auto'}")

    def act_erase() -> None:
        if _ask_bool("Erase ALL saved data (IP, credential, PIN, settings)?", False):
            store.reset()
            print("  [saved] configuration cleared to defaults (file removed)")

    # -- main menu loop -------------------------------------------------------
    while True:
        paired_txt = "paired" if cfg.paired else "not paired"
        print("\n" + "-" * 64)
        print(f"PS4: {cfg.ps4_ip or '(not set)'} | credential: "
              f"{'set' if cfg.credential else 'not set'} | {paired_txt} | mode: {cfg.launch_mode}")
        print("  1. Discover PS4 (UDP 987)          8. PS4 standby")
        print("  2. Set PS4 IP manually             9. Wake PS4 (Rest Mode)")
        print("  3. Credential setup                10. DNS/HTTP/HTTPS servers")
        print("  4. Pair / test login               11. Watch (auto-trigger)")
        print("  5. Launch User's Guide now         12. Settings")
        print("  6. Launch by Title ID              13. Show saved config")
        print("  7. Send single remote key          14. Erase saved data")
        print("  0. Exit")
        try:
            choice = _prompt("Select [0-14]: ")
        except _MenuBack:
            print("\nBye.")
            return 0
        if choice in ("0", "exit", "quit", ""):
            print("Bye.")
            return 0
        try:
            if choice == "1":
                act_discover()
            elif choice == "2":
                ip = _ask("PS4 IP", cfg.ps4_ip)
                if _valid_ipv4_or_empty(ip) and ip:
                    if cfg.ps4_ip != ip:
                        cfg.paired = False
                    cfg.ps4_ip = ip
                    save_and_report(f"PS4 IP {ip}")
                else:
                    print("  ! Not a valid IPv4 address.")
            elif choice == "3":
                act_credential_setup()
            elif choice == "4":
                # PIN is prompted mid-connection by login_with_pin_retry
                # (same-connection retry) — read the code from the PS4
                # screen at that prompt, while the connection is held open.
                run_action("Pair/test login", launch_guide=False, macro="", boot_title="")
            elif choice == "5":
                run_action("Launch User's Guide",
                           launch_guide=True, macro=cfg.rc_macro, boot_title="")
            elif choice == "6":
                title = _ask("Title ID", cfg.title_id).strip().upper() or cfg.title_id
                cfg.title_id = title
                run_action(f"Launch title {title}",
                           launch_guide=False, macro="", boot_title=title)
            elif choice == "7":
                keys = ", ".join(sorted(REMOTE_OPS))
                key = _prompt(f"Remote key ({keys}): ").lower()
                if key in REMOTE_OPS:
                    run_action(f"Send key '{key}'", launch_guide=False, macro="",
                               boot_title="", key=key)
                else:
                    print(f"  ! Unknown key {key!r}")
            elif choice == "8":
                run_action("PS4 standby", launch_guide=False, macro="",
                           boot_title="", standby=True)
            elif choice == "9":
                ip = ensure_ip()
                cred = ensure_credential()
                send_wakeup(ip, cred)
                print(f"  [done] WAKEUP sent to {ip}")
            elif choice == "10":
                act_dns_foreground()
            elif choice == "11":
                act_watch()
            elif choice == "12":
                act_settings()
            elif choice == "13":
                act_show_config()
            elif choice == "14":
                act_erase()
            else:
                print("  ! Unknown choice - enter a number 0-14.")
        except _MenuBack:
            continue
        except PocError as exc:
            print(f"  ! Error: {exc}")
        except KeyboardInterrupt:
            print("\n  (interrupted - back to menu)")
            continue
        except OSError as exc:
            print(f"  ! Network/OS error: {exc}")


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

    # --- persistent config store (firmware NVS equivalent) ---
    with tempfile.TemporaryDirectory() as td:
        cfg_path = Path(td) / "autojb4_poc.json"
        store = PocConfigStore(cfg_path)
        assert store.cfg.rc_macro == DEFAULT_MACRO and store.cfg.title_id == BROWSER_TITLE_ID
        assert store.cfg.redirect_target == DEFAULT_REDIRECT_TARGET and store.cfg.http_port == 80
        assert store.cfg.system_companion is True  # firmware default (info 0x0200)
        assert store.cfg.watch_direct_browser is False and store.cfg.use_boot2 is False
        assert store.cfg.key_transition_delay_ms == 200
        assert PocConfig.from_dict({"rc_macro": OLD_DEFAULT_MACRO}).rc_macro == DEFAULT_MACRO
        store.cfg.ps4_ip = "192.0.2.99"
        store.cfg.ps4_name = "Mock-PS4"
        store.cfg.credential = "c" * 64
        store.cfg.pin = "12345678"
        store.cfg.paired = True
        store.save()
        assert cfg_path.exists()
        store2 = PocConfigStore(cfg_path)
        assert store2.cfg.ps4_ip == "192.0.2.99" and store2.cfg.credential == "c" * 64
        assert store2.cfg.pin == "12345678" and store2.cfg.paired
        ns = cfg_to_args(store2.cfg)
        assert ns.ps4_ip == "192.0.2.99" and ns.launch_guide and ns.macro == DEFAULT_MACRO
        assert ns.used_pin == ""
        ns2 = cfg_to_args(store2.cfg, launch_guide=False, macro="", boot_title="NPXS20102")
        assert ns2.boot_title == "NPXS20102"
        assert mask_secret("c" * 64).startswith("cccccccc...") and mask_secret("") == "(not set)"
        store2.reset()
        assert not cfg_path.exists() and store2.cfg.ps4_ip == "" and not store2.cfg.credential
    log("config store save/load/reset OK")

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
    assert ops.count(OP_UP) == 11 and ops.count(OP_LEFT) == 1 and ops.count(OP_ENTER) == 3, f"macro counts wrong: {ops}"
    assert ops.count(OP_KEY_OFF) == 25, f"key_off count wrong: {ops}"
    log(f"TCP 997 loopback session OK (events={events})")

    # --- same-connection PIN retry (mock requires a PIN) ---
    priv2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub2_pem = priv2.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    events2: list = []
    srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv2.bind(("127.0.0.1", 0))
    srv2.listen(1)
    port2 = srv2.getsockname()[1]

    def server_thread2():
        conn, _ = srv2.accept()
        mock.handle_tcp_client(conn, priv2, required_pin="12345678", log_events=events2)

    t2 = threading.Thread(target=server_thread2, daemon=True)
    t2.start()
    s2 = Ps4Session(pub2_pem)
    assert s2.connect_and_login("127.0.0.1", port2, "d" * 64, pin="") == 20, \
        "mock should ask for PIN on empty login"
    # Mock returns 20 for a wrong PIN (real PS4: 23); same connection either way.
    assert s2.login_attempt("d" * 64, pin="00000000") == 20
    assert s2.login_attempt("d" * 64, pin="12345678") == 0, \
        "same-connection PIN retry should succeed"
    s2.bye()
    t2.join(timeout=10)
    srv2.close()
    pins_seen = [e[2] for e in events2 if e[0] == "Login"]
    assert pins_seen == ["", "00000000", "12345678"], f"mock PIN sequence wrong: {events2}"
    assert ("Bye",) in events2
    log("same-connection PIN retry loopback OK")

    # --- watch direct-browser launch (startTitle, no RemoteControl clicks) ---
    events3: list = []
    srv3 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv3.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv3.bind(("127.0.0.1", 0))
    srv3.listen(1)
    port3 = srv3.getsockname()[1]

    def server_thread3():
        conn, _ = srv3.accept()
        mock.handle_tcp_client(conn, priv, required_pin="", log_events=events3)

    t3 = threading.Thread(target=server_thread3, daemon=True)
    t3.start()
    _wcfg = PocConfig(credential="c" * 64, watch_direct_browser=True)
    _wargs = cfg_to_args(_wcfg)
    assert _wargs.boot_title == "" and _wargs.watch_direct_browser is True
    _rc = _watch_launch_once(_wargs, "127.0.0.1", port3, "c" * 64, pub_pem)
    assert _rc == 0, f"watch direct-browser launch failed rc={_rc}"
    t3.join(timeout=10)
    srv3.close()
    assert ("Boot", BROWSER_TITLE_ID) in events3, f"direct Boot missing: {events3}"
    assert not [e for e in events3 if e[0] == "RemoteControl"], \
        f"direct launch must not send RemoteControl clicks: {events3}"
    log("watch direct-browser loopback OK")

    # --- watch Vue spawn: verified via discovery running-app ---
    _real_discover = globals()["discover"]
    events4: list = []
    srv4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv4.bind(("127.0.0.1", 0))
    srv4.listen(1)
    port4 = srv4.getsockname()[1]

    def server_thread4():
        conn, _ = srv4.accept()
        mock.handle_tcp_client(conn, priv, required_pin="", log_events=events4)

    t4 = threading.Thread(target=server_thread4, daemon=True)
    t4.start()
    globals()["discover"] = lambda *a, **k: [DdpMessage(running_app_titleid="CUSA00960")]
    try:
        _vargs = cfg_to_args(PocConfig(credential="c" * 64, launch_mode="vue_app"))
        assert _vargs.boot_title == "CUSA00960" and _vargs.boot2 is True
        assert _vargs.launch_guide is False
        _rc = _watch_launch_once(_vargs, "127.0.0.1", port4, "c" * 64, pub_pem)
        assert _rc == 0, f"Vue spawn verified path failed rc={_rc}"
    finally:
        globals()["discover"] = _real_discover
    t4.join(timeout=10)
    srv4.close()
    assert ("Boot", "CUSA00960") in events4, f"Vue Boot missing: {events4}"
    assert not [e for e in events4 if e[0] == "RemoteControl"], \
        f"verified Vue spawn must not send clicks: {events4}"
    log("watch Vue spawn verified loopback OK")

    # --- watch Vue spawn: unverified -> User's Guide macro fallback ---
    events5: list = []
    srv5 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv5.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv5.bind(("127.0.0.1", 0))
    srv5.listen(4)
    port5 = srv5.getsockname()[1]

    def server_thread5():
        for _ in range(2):
            conn, _ = srv5.accept()
            mock.handle_tcp_client(conn, priv, required_pin="", log_events=events5)

    t5 = threading.Thread(target=server_thread5, daemon=True)
    t5.start()
    globals()["discover"] = lambda *a, **k: []
    try:
        _vargs2 = cfg_to_args(PocConfig(credential="c" * 64, launch_mode="vue_app"))
        _vargs2.vue_verify_timeout_s = 2.0
        _rc2 = _watch_launch_once(_vargs2, "127.0.0.1", port5, "c" * 64, pub_pem)
        assert _rc2 == 0, f"Vue fallback macro path failed rc={_rc2}"
    finally:
        globals()["discover"] = _real_discover
    t5.join(timeout=15)
    srv5.close()
    assert ("Boot", "CUSA00960") in events5, f"Vue Boot attempt missing: {events5}"
    assert ("RemoteControl", OP_OPEN_RC, 0) in events5, \
        f"fallback macro should open RemoteControl: {events5}"
    log("watch Vue spawn fallback loopback OK")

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

    # --- MiM capture dummy responder (SRCH -> 620, WAKEUP -> credential) ---
    cap_result: dict = {}

    def cap_thread():
        cap_result["cred"] = capture_credential(timeout=15.0, port=DDP_PORT,
                                                system_version="09000000")

    tc = threading.Thread(target=cap_thread, daemon=True)
    tc.start()
    time.sleep(0.5)
    cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cli.settimeout(2)
    rsp = b""
    for _ in range(5):
        cli.sendto(build_ddp_command("SRCH"), ("127.0.0.1", DDP_PORT))
        try:
            rsp, _ = cli.recvfrom(2048)
            break
        except socket.timeout:
            continue
    assert b"620 Server Standby" in rsp and b"host-name:AutoJB4" in rsp, \
        f"dummy standby response wrong: {rsp!r}"
    cli.sendto(build_ddp_command("WAKEUP", "e" * 64), ("127.0.0.1", DDP_PORT))
    tc.join(timeout=10)
    cli.close()
    assert cap_result.get("cred") == "e" * 64, f"MiM capture failed: {cap_result}"
    log("MiM capture dummy loopback OK")

    # --- account.dat parser (PS4 np profile record) ---
    _fake = bytearray(224)
    _fake[0x08:0x10] = bytes.fromhex("11" * 8)
    _fake[0x10:0x50] = b"ab" * 32
    _parsed = parse_account_dat(bytes(_fake), b"VueUser\x00\x00")
    assert _parsed["credential"] == "ab" * 32
    assert _parsed["account_id_hex"] == "1111111111111111"
    assert _parsed["username"] == "VueUser"
    log("account.dat parser OK")

    # --- DNS codec + server on loopback ---
    assert is_sony_blocked("fuk01.ps4.update.playstation.net")
    assert not is_sony_blocked("manuals.playstation.net")
    assert domain_matches("manuals.playstation.net", DEFAULT_REDIRECT_DOMAINS)
    assert signal_of("autojb4-done.playstation.net") == "done"
    assert build_redirect_url("cnsllg.github.io/psx") == "https://cnsllg.github.io/psx"
    assert build_redirect_url("cnsllg.github.io") == "https://cnsllg.github.io/"
    assert is_ipv4_literal("192.168.1.50") and not is_ipv4_literal("cnsllg.github.io")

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
        # static exploit serving for non-manuals hosts (IP redirect target)
        with tempfile.TemporaryDirectory() as td:
            _root = Path(td)
            (_root / "index.html").write_text("PSX-INDEX")
            (_root / "cache.manifest").write_text("CACHE MANIFEST\n")
            (_root / "src").mkdir()
            (_root / "src" / "main.js").write_text("// main")
            state.static_root = _root
            conn = http.client.HTTPConnection("127.0.0.1", state.http_port, timeout=5)
            conn.request("GET", "/", headers={"Host": "192.168.1.23"})
            resp = conn.getresponse()
            body = resp.read().decode()
            assert resp.status == 200 and body == "PSX-INDEX", (resp.status, body)
            conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", state.http_port, timeout=5)
            conn.request("GET", "/cache.manifest", headers={"Host": "192.168.1.23"})
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 200 and \
                (resp.getheader("Content-Type") or "").startswith("text/cache-manifest"), \
                resp.getheader("Content-Type")
            conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", state.http_port, timeout=5)
            conn.request("GET", "/../secret", headers={"Host": "192.168.1.23"})
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 404, resp.status
            conn.close()
            state.static_root = None
        log("static exploit serving loopback OK")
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
            "  %(prog)s                        (no arguments: interactive menu)\n"
            "  %(prog)s --interactive\n"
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
    p.add_argument("--system-companion", dest="system_companion", action="store_true", default=None,
                   help="SystemCompanion login info 0x0200, PIN from Remote Play Connection "
                        "Settings > Add Device (firmware default)")
    p.add_argument("--no-system-companion", dest="system_companion", action="store_false", default=None,
                   help="Second Screen login info 0x0201, PIN from Mobile App Connection "
                        "Settings > Add Device")
    p.add_argument("--launch-guide", action="store_true", help="navigate Settings > User's Guide via macro")
    p.add_argument("--macro", default="", help="RemoteControl macro spec, e.g. 'up,right*3,enter,wait:600,ps'")
    p.add_argument("--key", default="", help="send a single remote key, e.g. ps, enter, up")
    p.add_argument("--boot-title", default="", help="startTitle mode: boot this Title ID, e.g. NPXS20102")
    p.add_argument("--boot2", action="store_true", help="use Boot2/startTitle2 packet")
    p.add_argument("--standby", action="store_true", help="send PS4 standby command")
    p.add_argument("--press-ps-after-delay-ms", type=int, default=0,
                   help="wait this long after launch, then press PS (exit browser)")
    p.add_argument("--rc-key-delay-ms", type=int, default=80, help="remote key settle delay (default 80)")
    p.add_argument("--key-transition-delay-ms", type=int, default=None,
                   help="extra pause when the remote button changes (default: saved config, else 200)")
    p.add_argument("--wake", action="store_true", help="send WAKEUP (UDP 987) to wake PS4 from Rest Mode")
    p.add_argument("--capture-credential", action="store_true",
                   help="MiM capture: listen on UDP 987 for the Second Screen app credential")
    p.add_argument("--capture-timeout", type=float, default=60.0)
    p.add_argument("--watch", action="store_true",
                   help="daemon: auto-trigger once per PS4 boot/wake (latched)")
    p.add_argument("--poll-interval-s", type=float, default=2.0)
    p.add_argument("--dns-server", action="store_true", help="run the UDP 53 redirect/blocklist DNS server")
    p.add_argument("--dns-port", type=int, default=0, help="DNS UDP port (default: saved config, else 53)")
    p.add_argument("--dns-bind-ip", default="0.0.0.0")
    p.add_argument("--host-ip", default="", help="LAN IP of this PC (PS4 DNS target and redirect A record)")
    p.add_argument("--redirect-target", default="",
                   help="exploit host URL/IP for manuals.* (default: saved config, else cnsllg.github.io/psx)")
    p.add_argument("--redirect-domains", default="",
                   help="redirect domains, comma-separated (default: saved config)")
    p.add_argument("--exploit-root", default="",
                   help="static exploit root to serve after redirect "
                        "(default: saved config, else auto-detect ../psx/public; 'none' disables)")
    p.add_argument("--upstream", default="",
                   help="upstream DNS for forwarded queries (default: saved config, else 1.1.1.1)")
    p.add_argument("--http-port", type=int, default=0, help="status/redirect HTTP port (0=off, e.g. 80)")
    p.add_argument("--https-port", type=int, default=0, help="redirect HTTPS port (0=off, e.g. 443)")
    p.add_argument("--public-key-file", default="",
                   help="override RSA public key PEM (loopback/mock tests ONLY — never for a real PS4)")
    p.add_argument("--interactive", action="store_true",
                   help="numbered interactive menu (also the default with no arguments)")
    p.add_argument("--config", default="",
                   help="config file path (default: poc/autojb4_poc.json next to this script; "
                        "or env AUTOJB4_POC_CONFIG)")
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

    store = PocConfigStore(args.config or default_config_path())
    cfg = store.cfg
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # "--config <path>" alone still counts as "no mode selected" -> menu.
    _stripped = []
    _skip_next = False
    for _tok in raw_argv:
        if _skip_next:
            _skip_next = False
            continue
        if _tok == "--config":
            _skip_next = True
            continue
        if _tok.startswith("--config="):
            continue
        _stripped.append(_tok)
    if args.interactive or not _stripped:
        return run_interactive(store, public_key_pem)

    # CLI flags override the saved config; the saved config fills the gaps,
    # so repeat runs need no --ps4-ip/--credential/--pin arguments.
    _explicit_ip = bool(args.ps4_ip)
    if not args.ps4_ip and cfg.ps4_ip:
        args.ps4_ip = cfg.ps4_ip
    if not args.pin and cfg.pin:
        args.pin = cfg.pin
    if not args.passcode and cfg.passcode:
        args.passcode = cfg.passcode
    if args.system_companion is None:
        args.system_companion = cfg.system_companion
    if args.key_transition_delay_ms is None:
        args.key_transition_delay_ms = cfg.key_transition_delay_ms
    args.redirect_target = args.redirect_target or cfg.redirect_target
    args.redirect_domains = args.redirect_domains or cfg.redirect_domains
    args.upstream = args.upstream or cfg.upstream
    if not args.dns_port:
        args.dns_port = cfg.dns_port
    if args.dns_server or args.watch:
        if not args.http_port:
            args.http_port = cfg.http_port
        if not args.https_port:
            args.https_port = cfg.https_port

    try:
        if args.capture_credential:
            cred = capture_credential(timeout=args.capture_timeout)
            if cred:
                print(cred)
                cfg.credential = cred
                cfg.paired = False
                store.save()
                log(f"saved credential to {store.path}")
                return 0
            log("capture timed out without a credential")
            return 3

        credential = resolve_credential(args, saved_credential=cfg.credential)
        if credential and credential != cfg.credential:
            cfg.credential = credential
            cfg.paired = False
            store.save()
            log(f"saved credential to {store.path}")

        if args.wake:
            if not credential:
                raise PocError("--wake needs --credential or --decimal-account-id "
                               "(saved config is also accepted)")
            ip, _port = pick_ps4_ip(args, store)
            send_wakeup(ip, credential)
            log(f"WAKEUP sent to {ip}")
            return 0

        servers: list[ThreadingHTTPServer] = []
        dns_thread: threading.Thread | None = None
        state: PocState | None = None
        if args.dns_server or args.http_port or args.https_port:
            host_ip = args.host_ip or cfg.host_ip or (lan_ip_towards(args.ps4_ip)
                                       if args.ps4_ip else lan_ip_towards("1.1.1.1"))
            state = PocState(host_ip=host_ip, redirect_domains=args.redirect_domains,
                             redirect_target=args.redirect_target, upstream=args.upstream,
                             static_root=resolve_exploit_root(args.exploit_root or cfg.exploit_root))
            log(f"PC LAN IP for PS4 DNS/redirect: {host_ip} "
                "(set PS4 Primary+Secondary DNS to this IP)")
            if state.static_root:
                log(f"serving exploit static root: {state.static_root}")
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
            return run_watch(args, credential, public_key_pem, store)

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

        if args.discover and not (
                args.launch_guide or args.macro or args.key or args.boot_title or args.standby):
            found = discover(target_ip=args.ps4_ip if _explicit_ip else "255.255.255.255",
                             timeout=args.discover_timeout)
            if not found:
                log("no PS4 responded on UDP 987")
                return 3
            for msg in found:
                log(f"PS4 {msg.addr} name={msg.host_name!r} host-id={msg.host_id} "
                    f"status={msg.status_code} {msg.status_text} "
                    f"running-app={msg.running_app_titleid or '-'} "
                    f"system-version={msg.system_version}")
            first_ip = found[0].addr.rsplit(":", 1)[0]
            if cfg.ps4_ip != first_ip:
                cfg.paired = False
            cfg.ps4_ip = first_ip
            cfg.ps4_name = found[0].host_name
            cfg.ps4_host_id = found[0].host_id
            store.save()
            log(f"saved PS4 {found[0].host_name or first_ip} ({first_ip}) to {store.path}")
            return 0

        if not credential:
            raise PocError("one-shot session needs --credential or --decimal-account-id "
                           "(saved config is also accepted; or run with no arguments "
                           "for the interactive menu)")
        ip, port = pick_ps4_ip(args, store) if not args.ps4_ip else (args.ps4_ip, args.ps4_port)
        rc = run_one_shot(args, ip, port, credential, public_key_pem)
        # Login succeeded inside run_one_shot: persist pairing like the firmware.
        cfg.ps4_ip = ip
        cfg.paired = True
        if getattr(args, "used_pin", ""):
            cfg.pin = args.used_pin
        store.save()
        return rc

    except PocError as exc:
        log(f"error: {exc}")
        return 2
    except KeyboardInterrupt:
        log("interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
