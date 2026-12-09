"""Synthetic PQC TLS 1.3 / 1.2 PCAP generator for edge sensor testing & Wireshark validation."""

from __future__ import annotations

import argparse
import os
import struct
import time
from pathlib import Path

HELLO_RETRY_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)
DOWNGRD_TLS12 = b"DOWNGRD\x01"


def _ext(ext_type: int, payload: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(payload)) + payload


def _tls_record(content_type: int, payload: bytes) -> bytes:
    return struct.pack("!BHH", content_type, 0x0303, len(payload)) + payload


def _client_hello(sni: str, groups: list[int], key_shares: list[tuple[int, int]]) -> bytes:
    sni_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_bytes)) + sni_bytes
    exts = b"".join([
        _ext(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry),
        _ext(0x002B, b"\x02\x03\x04"),
        _ext(0x000A, struct.pack("!H", len(groups) * 2) + b"".join(struct.pack("!H", g) for g in groups)),
        _ext(0x000D, struct.pack("!HHH", 4, 0x0906, 0x0403)),
        _ext(
            0x0033,
            (
                lambda entries: struct.pack("!H", len(entries)) + entries
            )(
                b"".join(
                    struct.pack("!HH", gid, kx_len) + bytes([0x11] * kx_len)
                    for gid, kx_len in key_shares
                )
            ),
        ),
    ])

    body = b"".join([
        struct.pack("!H", 0x0303),
        os.urandom(32),
        b"\x00",
        struct.pack("!HHH", 4, 0x1302, 0x1301),
        b"\x01\x00",
        struct.pack("!H", len(exts)),
        exts,
    ])
    hs = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big") + body
    return _tls_record(0x16, hs)


def _server_hello(
    version: int,
    cipher: int,
    group_id: int | None,
    kx_len: int,
    *,
    is_hrr: bool = False,
    downgrade_tls12: bool = False,
) -> bytes:
    exts = b""
    if version == 0x0304:
        exts += _ext(0x002B, struct.pack("!H", 0x0304))
    if group_id is not None:
        if is_hrr:
            exts += _ext(0x0033, struct.pack("!H", group_id))
        else:
            exts += _ext(0x0033, struct.pack("!HH", group_id, kx_len) + bytes([0x22] * kx_len))

    if is_hrr:
        rnd = HELLO_RETRY_RANDOM
    else:
        rnd = bytearray(os.urandom(32))
        if downgrade_tls12:
            rnd[24:] = DOWNGRD_TLS12
        rnd = bytes(rnd)

    body = b"".join([
        struct.pack("!H", 0x0303),
        rnd,
        b"\x00",
        struct.pack("!HB", cipher, 0),
        (struct.pack("!H", len(exts)) + exts) if exts else b"",
    ])
    hs = struct.pack("!B", 0x02) + len(body).to_bytes(3, "big") + body
    return _tls_record(0x16, hs)


def _eth_ipv4_tcp(src_ip: bytes, src_port: int, dst_ip: bytes, dst_port: int, seq: int, payload: bytes) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    total_len = 20 + 20 + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0x4000, 64, 6, 0, src_ip, dst_ip)
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, 1, 0x50, 0x18, 65535, 0, 0)
    return eth + ip + tcp + payload


def generate_sample_pcap(out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    packets: list[bytes] = []

    cli = bytes([10, 0, 0, 10])
    srv_pqc = bytes([104, 16, 132, 229])
    srv_draft = bytes([93, 184, 216, 34])
    srv_legacy = bytes([198, 51, 100, 77])

    # Flow 1: Fragmented X25519MLKEM768 ClientHello (>1,400 B) + ServerHello
    ch1 = _client_hello("hybrid-pqc.example.com", [0x11EC, 0x001D], [(0x11EC, 1216)])
    sh1 = _server_hello(0x0304, 0x1302, 0x11EC, 1120)
    for off in range(0, len(ch1), 500):
        packets.append(_eth_ipv4_tcp(cli, 50001, srv_pqc, 443, 1000 + off, ch1[off : off + 500]))
    packets.append(_eth_ipv4_tcp(srv_pqc, 443, cli, 50001, 5000, sh1))

    # Flow 2: Deprecated X25519Kyber768Draft00 (0x6399)
    ch2 = _client_hello("draft-kyber.example.com", [0x6399, 0x001D], [(0x6399, 1216)])
    sh2 = _server_hello(0x0304, 0x1301, 0x6399, 1120)
    for off in range(0, len(ch2), 700):
        packets.append(_eth_ipv4_tcp(cli, 50002, srv_draft, 443, 2000 + off, ch2[off : off + 700]))
    packets.append(_eth_ipv4_tcp(srv_draft, 443, cli, 50002, 6000, sh2))

    # Flow 3: Active downgrade (client offers X25519MLKEM768; server returns DOWNGRD\x01 TLS 1.2)
    ch3 = _client_hello("downgrade-victim.example.com", [0x11EC, 0x001D], [(0x11EC, 1216)])
    sh3 = _server_hello(0x0303, 0xC02F, None, 0, downgrade_tls12=True)
    for off in range(0, len(ch3), 700):
        packets.append(_eth_ipv4_tcp(cli, 50003, srv_legacy, 443, 3000 + off, ch3[off : off + 700]))
    packets.append(_eth_ipv4_tcp(srv_legacy, 443, cli, 50003, 7000, sh3))

    now = int(time.time())
    with out_path.open("wb") as fh:
        fh.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for idx, frame in enumerate(packets):
            fh.write(struct.pack("<IIII", now, idx * 1000, len(frame), len(frame)))
            fh.write(frame)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic PQC TLS PCAP fixtures.")
    parser.add_argument("--out", default="tests/fixtures/sample_pqc.pcap")
    args = parser.parse_args()
    out = Path(args.out)
    generate_sample_pcap(out)
    print(f"Wrote synthetic PQC PCAP to {out}")


if __name__ == "__main__":
    main()
