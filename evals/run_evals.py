"""Immutable ground-truth differential, schema, ACVP, and failure-mode evals."""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

from jsonschema import validate as jsonschema_validate


HELLO_RETRY_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)
DOWNGRD_TLS12 = b"DOWNGRD\x01"
# Standard RFC 7748 Curve25519 basepoint u = 9 (valid non-small-order X25519 share).
X25519_BASEPOINT = bytes([9] + [0] * 31)


def _ext(ext_type: int, payload: bytes) -> bytes:
    return ext_type.to_bytes(2, "big") + len(payload).to_bytes(2, "big") + payload


def _tls_record(content_type: int, payload: bytes) -> bytes:
    return bytes([content_type]) + (0x0303).to_bytes(2, "big") + len(payload).to_bytes(2, "big") + payload


def _der_tlv(tag: int, val: bytes) -> bytes:
    if len(val) < 0x80:
        return bytes([tag, len(val)]) + val
    len_bytes = len(val).to_bytes((len(val).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(len_bytes)]) + len_bytes + val


def _encode_mlkem_ek(ek_len: int, d1: int, d2: int, corrupt_triplet: int = -1, corrupt_val: int = 3329) -> bytes:
    t_bytes = ek_len - 32
    out = bytearray()
    n_triplets = t_bytes // 3
    for t in range(n_triplets):
        c1 = corrupt_val if t == corrupt_triplet else d1
        c2 = d2
        out.append(c1 & 0xFF)
        out.append(((c1 >> 8) & 0x0F) | ((c2 & 0x0F) << 4))
        out.append((c2 >> 4) & 0xFF)
    out.extend(b"\xAB" * 32)
    return bytes(out)


def _client_hello_raw(sni: bytes, groups: list[int], key_shares: list[tuple[int, bytes]]) -> bytes:
    sni_entry = b"\x00" + len(sni).to_bytes(2, "big") + sni
    ks_payload = b"".join(g.to_bytes(2, "big") + len(k).to_bytes(2, "big") + k for g, k in key_shares)
    exts = b"".join([
        _ext(0x0000, len(sni_entry).to_bytes(2, "big") + sni_entry),
        _ext(0x002B, b"\x02\x03\x04"),
        _ext(0x000A, (len(groups) * 2).to_bytes(2, "big") + b"".join(g.to_bytes(2, "big") for g in groups)),
        _ext(0x000D, (4).to_bytes(2, "big") + (0x0906).to_bytes(2, "big") + (0x0403).to_bytes(2, "big")),
        _ext(0x0033, len(ks_payload).to_bytes(2, "big") + ks_payload),
    ])
    body = b"".join([
        (0x0303).to_bytes(2, "big"),
        os.urandom(32),
        b"\x00",
        (4).to_bytes(2, "big") + (0x1302).to_bytes(2, "big") + (0x1301).to_bytes(2, "big"),
        b"\x01\x00",
        len(exts).to_bytes(2, "big"),
        exts,
    ])
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return _tls_record(0x16, hs)


def _server_hello_raw(version: int, cipher: int, group_id: int | None, share: bytes, *, downgrade: bool = False) -> bytes:
    exts = b""
    if version == 0x0304:
        exts += _ext(0x002B, (0x0304).to_bytes(2, "big"))
    if group_id is not None:
        exts += _ext(0x0033, group_id.to_bytes(2, "big") + len(share).to_bytes(2, "big") + share)
    rnd = bytearray(os.urandom(32))
    if downgrade:
        rnd[24:] = DOWNGRD_TLS12
    body = b"".join([
        (0x0303).to_bytes(2, "big"),
        bytes(rnd),
        b"\x00",
        cipher.to_bytes(2, "big") + b"\x00",
        (len(exts).to_bytes(2, "big") + exts) if exts else b"",
    ])
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return _tls_record(0x16, hs)


def _legacy_t61_cert_record(cn_tag: int, cn_bytes: bytes) -> bytes:
    cn_oid = bytes([0x55, 0x04, 0x03])
    rsa_oid = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B])
    subj = _der_tlv(0x30, _der_tlv(0x31, _der_tlv(0x30, _der_tlv(0x06, cn_oid) + _der_tlv(cn_tag, cn_bytes))))
    spki = _der_tlv(0x30, _der_tlv(0x30, _der_tlv(0x06, rsa_oid)) + _der_tlv(0x03, b"\x00\x01\x02"))
    tbs = _der_tlv(0x30, _der_tlv(0x02, b"\x01") + _der_tlv(0x30, _der_tlv(0x06, rsa_oid)) + subj + _der_tlv(0x30, b"") + subj + spki)
    cert = _der_tlv(0x30, tbs + _der_tlv(0x30, _der_tlv(0x06, rsa_oid)) + _der_tlv(0x03, b"\x00\x03\x04"))
    cert_entry = len(cert).to_bytes(3, "big") + cert
    body = len(cert_entry).to_bytes(3, "big") + cert_entry
    hs = b"\x0B" + len(body).to_bytes(3, "big") + body
    return _tls_record(0x16, hs)


def _eth_ipv4_tcp(src_ip: str, src_port: int, dst_ip: str, dst_port: int, seq: int, flags: int, payload: bytes, *, ip_flags_hi: int = 0x40) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    total_len = 20 + 20 + len(payload)
    sip = socket.inet_aton(src_ip)
    dip = socket.inet_aton(dst_ip)
    ip = (
        bytes([0x45, 0])
        + total_len.to_bytes(2, "big")
        + (1).to_bytes(2, "big")
        + bytes([ip_flags_hi, 0])
        + bytes([64, 6])
        + b"\x00\x00"
        + sip
        + dip
    )
    tcp = (
        src_port.to_bytes(2, "big")
        + dst_port.to_bytes(2, "big")
        + (seq & 0xFFFFFFFF).to_bytes(4, "big")
        + (1).to_bytes(4, "big")
        + bytes([0x50, flags])
        + (65535).to_bytes(2, "big")
        + b"\x00\x00\x00\x00"
    )
    return eth + ip + tcp + payload


def _write_pcap(path: Path, frames: list[tuple[int, bytes]]) -> None:
    ghdr = (
        (0xA1B2C3D4).to_bytes(4, "little")
        + (2).to_bytes(2, "little")
        + (4).to_bytes(2, "little")
        + (0).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (65535).to_bytes(4, "little")
        + (1).to_bytes(4, "little")
    )
    with path.open("wb") as f:
        f.write(ghdr)
        for ts_us, frame in frames:
            sec = ts_us // 1_000_000
            usec = ts_us % 1_000_000
            f.write(sec.to_bytes(4, "little"))
            f.write(usec.to_bytes(4, "little"))
            f.write(len(frame).to_bytes(4, "little"))
            f.write(len(frame).to_bytes(4, "little"))
            f.write(frame)


def _walk_tshark_values(obj: object, target_key: str, out: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == target_key:
                if isinstance(v, list):
                    out.extend(str(x) for x in v)
                else:
                    out.append(str(v))
            else:
                _walk_tshark_values(v, target_key, out)
    elif isinstance(obj, list):
        for item in obj:
            _walk_tshark_values(item, target_key, out)


def _capture_live_openssl_frames(tmp_dir: Path, start_ts_us: int) -> list[tuple[int, bytes]]:
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return []

    cert_file = tmp_dir / "srv.crt"
    key_file = tmp_dir / "srv.key"
    gen = subprocess.run(
        [
            openssl_bin, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", str(key_file), "-out", str(cert_file), "-days", "1", "-nodes",
            "-subj", "/CN=live-openssl.eval",
        ],
        capture_output=True, text=True, check=False,
    )
    if gen.returncode != 0:
        return []

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3

    c2s_bytes = bytearray()
    s2c_bytes = bytearray()

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(1)
    srv_port = srv_sock.getsockname()[1]

    proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy_sock.bind(("127.0.0.1", 0))
    proxy_sock.listen(1)
    proxy_port = proxy_sock.getsockname()[1]

    def run_server() -> None:
        conn, _ = srv_sock.accept()
        with ctx.wrap_socket(conn, server_side=True) as tls:
            tls.recv(16)
            tls.sendall(b"OK")

    def run_proxy() -> None:
        cli_conn, _ = proxy_sock.accept()
        up_conn = socket.create_connection(("127.0.0.1", srv_port), timeout=5.0)
        cli_conn.settimeout(2.0)
        up_conn.settimeout(2.0)

        def pump(src: socket.socket, dst: socket.socket, sink: bytearray) -> None:
            try:
                while True:
                    chunk = src.recv(4096)
                    if not chunk:
                        break
                    sink.extend(chunk)
                    dst.sendall(chunk)
            except OSError:
                pass

        t1 = threading.Thread(target=pump, args=(cli_conn, up_conn, c2s_bytes), daemon=True)
        t2 = threading.Thread(target=pump, args=(up_conn, cli_conn, s2c_bytes), daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)
        cli_conn.close()
        up_conn.close()

    t_srv = threading.Thread(target=run_server, daemon=True)
    t_px = threading.Thread(target=run_proxy, daemon=True)
    t_srv.start()
    t_px.start()

    cctx = ssl.create_default_context()
    cctx.check_hostname = False
    cctx.verify_mode = ssl.CERT_NONE
    cctx.minimum_version = ssl.TLSVersion.TLSv1_3
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0) as raw_cli:
        with cctx.wrap_socket(raw_cli, server_hostname="live-openssl.eval") as tls_cli:
            tls_cli.sendall(b"PING")
            tls_cli.recv(16)

    t_srv.join(timeout=2.0)
    t_px.join(timeout=2.0)
    srv_sock.close()
    proxy_sock.close()

    if not c2s_bytes or not s2c_bytes:
        return []
    return [
        (start_ts_us, _eth_ipv4_tcp("10.10.0.10", 51000, "10.10.0.20", 443, 1, 0x02, b"")),
        (start_ts_us + 100, _eth_ipv4_tcp("10.10.0.20", 443, "10.10.0.10", 51000, 1, 0x12, b"")),
        (start_ts_us + 200, _eth_ipv4_tcp("10.10.0.10", 51000, "10.10.0.20", 443, 2, 0x18, bytes(c2s_bytes))),
        (start_ts_us + 300, _eth_ipv4_tcp("10.10.0.20", 443, "10.10.0.10", 51000, 2, 0x18, bytes(s2c_bytes))),
    ]


def _run_differential_and_e2e_evals(edge_bin: Path, worker_bin: Path, schema_path: Path, tmp_dir: Path) -> None:
    ek768 = _encode_mlkem_ek(1184, 3328, 1234)
    hybrid_ch = ek768 + X25519_BASEPOINT
    hybrid_sh = b"\x22" * 1088 + X25519_BASEPOINT

    frames: list[tuple[int, bytes]] = []
    # Case A: Valid X25519MLKEM768 TLS 1.3 handshake -> HYBRID_PQC_READY
    frames.append((1_000_000, _eth_ipv4_tcp("10.0.1.10", 40001, "198.51.100.1", 443, 1, 0x02, b"")))
    frames.append((1_000_100, _eth_ipv4_tcp("198.51.100.1", 443, "10.0.1.10", 40001, 1, 0x12, b"")))
    frames.append((1_000_200, _eth_ipv4_tcp("10.0.1.10", 40001, "198.51.100.1", 443, 2, 0x18,
                                            _client_hello_raw(b"hybrid.eval.example", [0x11EC, 0x001D], [(0x11EC, hybrid_ch)]))))
    frames.append((1_000_300, _eth_ipv4_tcp("198.51.100.1", 443, "10.0.1.10", 40001, 2, 0x18,
                                            _server_hello_raw(0x0304, 0x1302, 0x11EC, hybrid_sh))))

    # Case B: Modern PQC browser talking to ordinary classical x25519 server -> MUST be CLASSICAL_ONLY, NOT DOWNGRADE_DETECTED
    frames.append((2_000_000, _eth_ipv4_tcp("10.0.1.10", 40002, "198.51.100.2", 443, 100, 0x18,
                                            _client_hello_raw(b"classical-server.eval", [0x11EC, 0x001D], [(0x11EC, hybrid_ch)]))))
    frames.append((2_000_100, _eth_ipv4_tcp("198.51.100.2", 443, "10.0.1.10", 40002, 200, 0x18,
                                            _server_hello_raw(0x0304, 0x1301, 0x001D, X25519_BASEPOINT))))

    # Case C: Active RFC 8446 DOWNGRD\x01 MitM -> DOWNGRADE_DETECTED
    frames.append((3_000_000, _eth_ipv4_tcp("10.0.1.10", 40003, "198.51.100.3", 443, 100, 0x18,
                                            _client_hello_raw(b"downgrade.eval", [0x11EC, 0x001D], [(0x11EC, hybrid_ch)]))))
    frames.append((3_000_100, _eth_ipv4_tcp("198.51.100.3", 443, "10.0.1.10", 40003, 200, 0x18,
                                            _server_hello_raw(0x0303, 0xC02F, None, b"", downgrade=True))))

    # Case D: Cross-flow PQC RST -> immediate classical retry -> DOWNGRADE_DETECTED
    frames.append((4_000_000, _eth_ipv4_tcp("10.0.1.10", 40004, "198.51.100.4", 443, 100, 0x18,
                                            _client_hello_raw(b"retry-fail.eval", [0x11EC, 0x001D], [(0x11EC, hybrid_ch)]))))
    frames.append((4_010_000, _eth_ipv4_tcp("198.51.100.4", 443, "10.0.1.10", 40004, 1, 0x04, b"")))
    frames.append((5_000_000, _eth_ipv4_tcp("10.0.1.10", 40005, "198.51.100.4", 443, 100, 0x18,
                                            _client_hello_raw(b"retry-classical.eval", [0x001D], [(0x001D, X25519_BASEPOINT)]))))
    frames.append((5_010_000, _eth_ipv4_tcp("198.51.100.4", 443, "10.0.1.10", 40005, 200, 0x18,
                                            _server_hello_raw(0x0304, 0x1301, 0x001D, X25519_BASEPOINT))))

    # Case E+F+G: Ack-first non-443 + Midstream OOO ClientHello + Non-UTF8 SNI + T61String cert + IPv4 MF=1 fragment noise
    weird_ch = _client_hello_raw(b"\xFF\xFEmid-ooo.eval", [0x11EC, 0x001D], [(0x11EC, hybrid_ch)])
    frames.append((6_000_000, _eth_ipv4_tcp("198.51.100.5", 8443, "10.0.1.10", 51234, 900, 0x10, b"")))
    frames.append((6_000_100, _eth_ipv4_tcp("10.0.1.10", 51234, "198.51.100.5", 8443, 535, 0x18, weird_ch[35:])))
    frames.append((6_000_200, _eth_ipv4_tcp("10.0.1.10", 51234, "198.51.100.5", 8443, 500, 0x18, weird_ch[:35])))
    frames.append((6_000_250, _eth_ipv4_tcp("198.51.100.5", 8443, "10.0.1.10", 51234, 900, 0x18, b"\x99" * 12, ip_flags_hi=0x20)))
    frames.append((6_000_300, _eth_ipv4_tcp("198.51.100.5", 8443, "10.0.1.10", 51234, 900, 0x18,
                                            _server_hello_raw(0x0303, 0xC02F, None, b"") + _legacy_t61_cert_record(0x14, b"m\xfcll.eval") + _tls_record(0x16, b"\x0e\x00\x00\x00"))))

    live_frames = _capture_live_openssl_frames(tmp_dir, 7_000_000)
    frames.extend(live_frames)

    eval_pcap = tmp_dir / "eval_suite.pcap"
    _write_pcap(eval_pcap, frames)

    # 1. Dry-run differential check vs tshark -r - -T json
    dry_jsonl = tmp_dir / "dry_artifacts.jsonl"
    subprocess.run(
        [str(edge_bin), "--pcap", str(eval_pcap), "--dry-run", "--output", str(dry_jsonl)],
        check=True,
        capture_output=True,
        text=True,
    )
    edge_arts = [json.loads(line) for line in dry_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(edge_arts) >= 6, f"Expected >=6 reassembled flows, got {len(edge_arts)}"
    edge_snis = {a["client_hello"]["sni"] for a in edge_arts}
    ooo_art = next((a for a in edge_arts if a["client_hello"]["sni"].endswith("mid-ooo.eval")), None)
    assert ooo_art is not None, f"Missing sanitized midstream OOO artifact in {edge_snis}"
    assert ooo_art["src_port"] == 51234 and ooo_art["dst_port"] == 8443, f"ACK-first direction wrong: {ooo_art}"
    assert ooo_art["certificate"]["subject_cn"] == "müll.eval", f"Bad T61String CN: {ooo_art['certificate']}"

    tshark_bin = shutil.which("tshark")
    if tshark_bin:
        ts_proc = subprocess.run(
            [
                tshark_bin,
                "-r", "-",
                "-T", "json",
                "-Y", "tls.handshake.type == 1 || tls.handshake.type == 2",
                "-e", "tls.handshake.type",
                "-e", "tls.handshake.extensions_server_name",
                "-e", "tls.handshake.extensions_supported_group",
                "-e", "tls.handshake.extensions_key_share_group",
                "-e", "tls.handshake.ciphersuite",
            ],
            input=eval_pcap.read_bytes(),
            capture_output=True,
            check=True,
        )
        tshark_pkts = json.loads(ts_proc.stdout.decode("utf-8", errors="replace"))
        tshark_snis: set[str] = set()
        tshark_groups: set[int] = set()
        tshark_key_shares: set[int] = set()
        tshark_ciphers: set[int] = set()
        for pkt in tshark_pkts:
            vals: list[str] = []
            _walk_tshark_values(pkt, "tls.handshake.extensions_server_name", vals)
            tshark_snis.update(vals)
            for key, target in (
                ("tls.handshake.extensions_supported_group", tshark_groups),
                ("tls.handshake.extensions_key_share_group", tshark_key_shares),
                ("tls.handshake.ciphersuite", tshark_ciphers),
            ):
                nums: list[str] = []
                _walk_tshark_values(pkt, key, nums)
                for n in nums:
                    try:
                        target.add(int(n, 0))
                    except ValueError:
                        pass

        edge_groups = {
            g for a in edge_arts for g in a["client_hello"].get("supported_groups", [])
        }
        edge_selected = {
            a["server_hello"]["selected_group"]
            for a in edge_arts
            if a.get("server_hello") and a["server_hello"].get("selected_group") is not None
        }
        edge_ciphers = {
            a["server_hello"]["cipher_suite"]
            for a in edge_arts
            if a.get("server_hello")
        }
        for ascii_sni in ("hybrid.eval.example", "classical-server.eval", "downgrade.eval"):
            assert ascii_sni in tshark_snis, f"tshark missing {ascii_sni}: {tshark_snis}"
            assert ascii_sni in edge_snis, f"pqc_edge missing {ascii_sni}: {edge_snis}"
        assert 0x11EC in tshark_groups and 0x11EC in edge_groups
        assert 0x11EC in tshark_key_shares and 0x11EC in edge_selected
        assert 0x1302 in tshark_ciphers and 0x1302 in edge_ciphers
        if live_frames:
            assert "live-openssl.eval" in tshark_snis and "live-openssl.eval" in edge_snis

    # 2. Live E2E Worker + CycloneDX 1.6 Schema Gate
    verdicts_jsonl = tmp_dir / "eval_verdicts.jsonl"
    cbom_json_path = tmp_dir / "eval_cbom.json"
    env = os.environ.copy()
    env["PORT"] = "18089"
    worker_proc = subprocess.Popen([str(worker_bin)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(40):
            try:
                with urllib.request.urlopen("http://127.0.0.1:18089/healthz", timeout=1.0) as resp:
                    if resp.status == 200:
                        break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("pqc_worker failed to bind 18089 during evals")

        subprocess.run(
            [
                str(edge_bin),
                "--pcap", str(eval_pcap),
                "--endpoint", "http://127.0.0.1:18089/v1/verify-batch",
                "--batch-size", "2",
                "--flush-ms", "100",
                "--spool-db", str(tmp_dir / "eval_spool.db"),
                "--output", str(verdicts_jsonl),
                "--cbom-out", str(cbom_json_path),
            ],
            check=True,
        )

        verdicts = [json.loads(line) for line in verdicts_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
        by_sni = {v["sni"]: v for v in verdicts}
        assert by_sni["hybrid.eval.example"]["posture_tier"] == "HYBRID_PQC_READY"
        assert by_sni["classical-server.eval"]["posture_tier"] == "CLASSICAL_ONLY"
        assert by_sni["classical-server.eval"]["client_offered_pqc"] is True
        assert by_sni["classical-server.eval"]["downgrade_detected"] is False
        assert by_sni["downgrade.eval"]["posture_tier"] == "DOWNGRADE_DETECTED"
        assert by_sni["retry-classical.eval"]["posture_tier"] == "DOWNGRADE_DETECTED"
        assert cbom_json_path.exists(), "--cbom-out failed to write CycloneDX CBOM file"

        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        cbom = json.loads(cbom_json_path.read_text(encoding="utf-8"))
        jsonschema_validate(instance=cbom, schema=schema)

        # 3. ACVP ML-KEM modulus boundary vectors against /v1/verify-batch
        acvp_path = Path(__file__).parent / "acvp_mlkem_vectors.json"
        acvp = json.loads(acvp_path.read_text(encoding="utf-8"))
        for idx, case in enumerate(acvp["cases"]):
            ek = _encode_mlkem_ek(
                case["ek_len"],
                case["coeff_fill"],
                case["coeff_fill"],
                case["corrupt_triplet_idx"],
                case.get("corrupt_coeff", 3329),
            )
            art = {
                "flow_id": f"acvp-{idx}",
                "dst_ip": "192.0.2.1",
                "dst_port": 443,
                "client_hello": {
                    "sni": f"{case['name']}.acvp",
                    "supported_groups": [case["group_id"]],
                    "key_shares": [{
                        "group_id": case["group_id"],
                        "group_name": case["kem_alg"],
                        "byte_length": len(ek),
                        "key_exchange_b64": base64.b64encode(ek).decode("ascii"),
                    }],
                },
            }
            req_data = json.dumps({"sensor_id": "eval", "batch_id": f"acvp-{idx}", "artifacts": [art]}).encode("utf-8")
            req = urllib.request.Request(
                "http://127.0.0.1:18089/v1/verify-batch",
                data=req_data,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=5.0) as r:
                resp = json.loads(r.read().decode("utf-8"))
                jsonschema_validate(instance=resp["cyclonedx_cbom"], schema=schema)
                mod_ok = resp["verdicts"][0]["oqs_validation"]["kem_modulus_ok"]
                assert mod_ok == case["expected_valid"], f"ACVP case {case['name']} mismatch: got {mod_ok}"

        # 4. CLI failure-mode & advisor JSONL checks
        t0 = time.monotonic()
        bad_cli = subprocess.run(
            [str(edge_bin), "--pcap", str(eval_pcap), "--batch-size", "0", "--dry-run"],
            capture_output=True, text=True, timeout=2.0, check=False,
        )
        assert bad_cli.returncode != 0, "--batch-size 0 unexpectedly exited 0"
        assert (time.monotonic() - t0) < 1.5, "--batch-size 0 stalled too long"

        adv_env = os.environ.copy()
        adv_env.pop("GEMINI_API_KEY", None)
        adv_proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve().parent.parent / "tools" / "gemini_advisor.py"),
             "--input", str(verdicts_jsonl)],
            env=adv_env, capture_output=True, text=True, check=False,
        )
        assert adv_proc.returncode == 2
        lines = [json.loads(ln) for ln in verdicts_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(lines) >= 6
    finally:
        worker_proc.terminate()
        worker_rc = worker_proc.wait(timeout=10)
        assert worker_rc == 0, f"pqc_worker exited non-zero on shutdown (possible leak): rc={worker_rc}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run PQC scanner differential, schema, and ACVP evals.")
    parser.add_argument("--edge-bin", required=True, help="Path to built pqc_edge binary")
    parser.add_argument("--worker-bin", required=True, help="Path to built pqc_worker binary")
    parser.add_argument("--schema", default=str(Path(__file__).parent / "bom-1.6.schema.json"))
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="pqc_eval_") as tmp:
        _run_differential_and_e2e_evals(Path(args.edge_bin), Path(args.worker_bin), Path(args.schema), Path(tmp))
    print("All PQC differential, CycloneDX 1.6 schema, ACVP, and CLI evals PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
