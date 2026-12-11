#!/usr/bin/env python3
"""Mock PS4 Second Screen server (UDP 987 + TCP 997) and wire-level self-test."""

import argparse
import os
import socket
import struct
import subprocess
import threading
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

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


def pad16(data: bytes) -> bytes:
    rem = len(data) % 16
    return data if rem == 0 else data + b"\x00" * (16 - rem)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("EOF")
        buf.extend(chunk)
    return bytes(buf)


def handle_tcp_client(conn: socket.socket, private_key, required_pin: str = "", log_events=None):
    events = log_events if log_events is not None else []
    with conn:
        chello = recv_exact(conn, 28)
        length, ptype, ver = struct.unpack_from("<III", chello, 0)
        assert length == 28 and ptype == 0x6F636370, f"Bad ClientHello: {length}, {ptype:#x}"
        events.append(("ClientHello", ver))

        seed = os.urandom(16)
        shello = struct.pack("<IIII", 36, 0x6F636370, 0x00020000, 0) + b"\x00\x00\x00\x00" + seed
        conn.sendall(shello)

        handshake = recv_exact(conn, 280)
        h_len, h_type = struct.unpack_from("<II", handshake, 0)
        assert h_len == 280 and h_type == 32, f"Bad Handshake: {h_len}, {h_type}"
        enc_key = handshake[8:264]
        echo_seed = handshake[264:280]
        assert echo_seed == seed, "Seed mismatch"

        aes_key = private_key.decrypt(
            enc_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA1()),
                algorithm=hashes.SHA1(),
                label=None,
            ),
        )
        assert len(aes_key) == 16

        cipher = Cipher(algorithms.AES(aes_key), modes.CBC(seed))
        enc = cipher.encryptor()
        dec = cipher.decryptor()

        def send_pkt(raw: bytes):
            conn.sendall(enc.update(pad16(raw)))

        def recv_pkt() -> bytes:
            first = dec.update(recv_exact(conn, 16))
            pkt_len = struct.unpack_from("<I", first, 0)[0]
            aligned = ((pkt_len + 15) // 16) * 16
            if aligned > 16:
                rest = dec.update(recv_exact(conn, aligned - 16))
                return first + rest
            return first

        while True:
            try:
                pkt = recv_pkt()
            except ConnectionError:
                break
            pkt_len, pkt_type = struct.unpack_from("<II", pkt, 0)
            if pkt_type == 30:  # Login
                pin = pkt[368:384].split(b"\x00", 1)[0].decode("ascii", "ignore")
                cred = pkt[16:80].split(b"\x00", 1)[0].decode("ascii", "ignore")
                events.append(("Login", cred, pin))
                if required_pin and pin != required_pin:
                    send_pkt(struct.pack("<III", 12, 7, 20))  # PIN_IS_NEEDED
                else:
                    send_pkt(struct.pack("<III", 12, 7, 0))
            elif pkt_type == 20:  # Status
                events.append(("Status", struct.unpack_from("<I", pkt, 8)[0]))
            elif pkt_type == 10:  # Boot / startTitle
                title_id = pkt[8:24].split(b"\x00", 1)[0].decode("ascii", "ignore")
                events.append(("Boot", title_id))
                # Send a ServerStatus heartbeat before BootResult to test heartbeat handling.
                send_pkt(struct.pack("<III", 12, 18, 0))
                send_pkt(struct.pack("<III", 12, 11, 0))
            elif pkt_type == 36:  # Boot2 / startTitle2 (title at offset 92)
                title_id = pkt[92:108].split(b"\x00", 1)[0].decode("ascii", "ignore")
                events.append(("Boot", title_id))
                send_pkt(struct.pack("<III", 12, 18, 0))
                send_pkt(struct.pack("<III", 12, 37, 0))
            elif pkt_type == 28:  # RemoteControl
                op, hold = struct.unpack_from("<II", pkt, 8)
                events.append(("RemoteControl", op, hold))
            elif pkt_type == 26:  # Standby
                events.append(("Standby",))
                send_pkt(struct.pack("<III", 12, 27, 0))
            elif pkt_type == 4:  # Bye
                events.append(("Bye",))
                break


def run_self_test():
    # 1. Verify Sony's static RSA-2048 public key parses and encrypts 16 bytes with OAEP-SHA1.
    sony_pub = serialization.load_pem_public_key(SONY_PUBLIC_KEY_PEM)
    assert sony_pub.key_size == 2048
    ct = sony_pub.encrypt(
        os.urandom(16),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA1()),
            algorithm=hashes.SHA1(),
            label=None,
        ),
    )
    assert len(ct) == 256

    # 2. Load C++ wire vectors from build/host/test_protocol(.exe) --wire-dump.
    repo_root = Path(__file__).resolve().parents[3]
    exe_name = "test_protocol.exe" if os.name == "nt" else "test_protocol"
    exe = repo_root / "build" / "host" / exe_name
    assert exe.exists(), f"Missing {exe}; compile test_protocol.cpp first"
    out = subprocess.check_output([str(exe), "--wire-dump"], text=True)
    wires = {}
    for line in out.strip().splitlines():
        k, v = line.split("=", 1)
        wires[k] = bytes.fromhex(v)

    # 3. Spin up localhost mock PS4 TCP 997 server and drive C++ wire packets through it.
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    events = []

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def server_thread():
        conn, _ = srv.accept()
        handle_tcp_client(conn, priv, required_pin="", log_events=events)

    t = threading.Thread(target=server_thread, daemon=True)
    t.start()

    with socket.create_connection(("127.0.0.1", port), timeout=5) as cli:
        cli.sendall(wires["CHELLO"])
        shello = recv_exact(cli, 36)
        seed = shello[20:36]

        aes_key = os.urandom(16)
        enc_key = pub.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA1()),
                algorithm=hashes.SHA1(),
                label=None,
            ),
        )
        handshake = struct.pack("<II", 280, 32) + enc_key + seed
        cli.sendall(handshake)

        cipher = Cipher(algorithms.AES(aes_key), modes.CBC(seed))
        enc = cipher.encryptor()
        dec = cipher.decryptor()

        def cli_send(raw: bytes):
            cli.sendall(enc.update(raw))

        def cli_recv() -> tuple[int, int]:
            plain = dec.update(recv_exact(cli, 16))
            _, ptype, res = struct.unpack_from("<III", plain, 0)
            return ptype, res

        cli_send(wires["LOGIN"])
        assert cli_recv() == (7, 0)
        cli_send(wires["STATUS"])

        cli_send(wires["BOOT"])
        assert cli_recv() == (18, 0)  # ServerStatus heartbeat
        cli_send(wires["STATUS"])
        assert cli_recv() == (11, 0)  # BootResult OK

        cli_send(wires["OPEN_RC"])
        cli_send(wires["PS"])
        cli_send(wires["KEY_OFF"])
        cli_send(wires["CLOSE_RC"])
        cli_send(wires["BYE"])

    t.join(timeout=5)
    srv.close()

    assert ("Boot", "NPXS20102") in events, f"Missing Boot NPXS20102 in {events}"
    assert ("RemoteControl", 1024, 0) in events
    assert ("RemoteControl", 128, 0) in events
    assert ("RemoteControl", 256, 0) in events
    assert ("RemoteControl", 2048, 0) in events
    assert ("Bye",) in events
    print("Mock PS4 wire-level self-test passed:", events)


def serve(pin: str):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def udp_loop():
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp.bind(("0.0.0.0", 987))
        print("Mock PS4 UDP 987 listening...")
        while True:
            data, addr = udp.recvfrom(1024)
            text = data.decode("utf-8", "ignore")
            if text.startswith("SRCH"):
                rsp = (
                    "HTTP/1.1 200 Ok\n"
                    "host-id:1234567890AB\n"
                    "host-type:PS4\n"
                    "host-name:Mock-PS4\n"
                    "host-request-port:997\n"
                    "system-version:09000011\n"
                    "device-discovery-protocol-version:00020020\n"
                ).encode("utf-8")
                udp.sendto(rsp, addr)

    threading.Thread(target=udp_loop, daemon=True).start()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 997))
    srv.listen(4)
    print("Mock PS4 TCP 997 listening...")
    while True:
        conn, addr = srv.accept()
        events = []
        print("TCP connection from", addr)
        handle_tcp_client(conn, priv, required_pin=pin, log_events=events)
        print("Session events:", events)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--pin", default="")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
    elif args.serve:
        serve(args.pin)
    else:
        parser.print_help()
