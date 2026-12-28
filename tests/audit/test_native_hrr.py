# SPDX-License-Identifier: Apache-2.0
"""HelloRetryRequest handling in the native TLS probe (v0.2.0a2).

Background (CHANGELOG, "Known defect — TLS audit blind to hybrid-preferring
servers", found 2026-12-07): servers that prefer X25519MLKEM768 answer a
ClientHello carrying only an X25519 share with an HRR whose key_share is
the bare 2-byte group. ``parse_server_hello`` rejected that as
"key_share too short", so every such server scored ``unknown``.

These tests pin:
  1. HRR parsing (group-only key_share, cookie), and that the strict
     non-HRR form is unchanged.
  2. The second ClientHello repeats random/session_id/X25519 share, puts
     the X25519MLKEM768 share first with the right length, and echoes the
     cookie. (Skipped without liboqs.)
  3. The post-HRR transcript prefix (RFC 8446 §4.4.1 message_hash).
  4. The hybrid shared-secret layout against a locally simulated server.
     (Skipped without liboqs.)
  5. Probe fallback without liboqs: an HRR demanding a PQ group is reported
     as ``status="ok"`` with the demanded group and
     ``handshake_completed="false"`` — not as a parse failure.
  6. End to end against OpenSSL >= 3.5 ``s_server`` preferring
     X25519MLKEM768: the probe completes the hybrid handshake and reads the
     certificate. (Skipped when no such OpenSSL binary is found.)
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import shutil
import socket
import struct
import subprocess
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.x509.oid import NameOID

from qwashed.audit import _tls_wire as w
from qwashed.audit.probe import NativeTlsProbe
from qwashed.audit.schemas import AuditTarget

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _hrr_body(
    group: int, *, cipher: int = w.CIPHER_TLS13_AES_128_GCM_SHA256, cookie: bytes | None = None
) -> bytes:
    """A HelloRetryRequest ServerHello body demanding ``group``."""
    exts = w._u16(w.EXT_SUPPORTED_VERSIONS) + w._vec16(w._u16(w.TLS_1_3))
    exts += w._u16(w.EXT_KEY_SHARE) + w._vec16(w._u16(group))
    if cookie is not None:
        exts += w._u16(w.EXT_COOKIE) + w._vec16(w._vec16(cookie))
    return (
        w._u16(w.TLS_1_2)
        + w.HRR_RANDOM
        + w._vec8(b"\x11" * 32)
        + w._u16(cipher)
        + b"\x00"
        + w._vec16(exts)
    )


def _parse_key_share_entries(ch_handshake_message: bytes) -> list[tuple[int, bytes]]:
    """Walk a ClientHello handshake message and return its key_share entries."""
    body = ch_handshake_message[4:]
    cur = 2 + 32
    sid_len = body[cur]
    cur += 1 + sid_len
    cs_len = struct.unpack(">H", body[cur : cur + 2])[0]
    cur += 2 + cs_len
    comp_len = body[cur]
    cur += 1 + comp_len
    ext_total = struct.unpack(">H", body[cur : cur + 2])[0]
    cur += 2
    end = cur + ext_total
    while cur < end:
        et, el = struct.unpack(">HH", body[cur : cur + 4])
        data = body[cur + 4 : cur + 4 + el]
        cur += 4 + el
        if et == w.EXT_KEY_SHARE:
            entries = []
            inner_len = struct.unpack(">H", data[:2])[0]
            p = 2
            while p < 2 + inner_len:
                g, kl = struct.unpack(">HH", data[p : p + 4])
                entries.append((g, data[p + 4 : p + 4 + kl]))
                p += 4 + kl
            return entries
    return []


def _ext(ch_handshake_message: bytes, ext_type: int) -> bytes | None:
    body = ch_handshake_message[4:]
    cur = 2 + 32
    cur += 1 + body[cur]
    cur += 2 + struct.unpack(">H", body[cur : cur + 2])[0]
    cur += 1 + body[cur]
    ext_total = struct.unpack(">H", body[cur : cur + 2])[0]
    cur += 2
    end = cur + ext_total
    while cur < end:
        et, el = struct.unpack(">HH", body[cur : cur + 4])
        if et == ext_type:
            return body[cur + 4 : cur + 4 + el]
        cur += 4 + el
    return None


# ---------------------------------------------------------------------------
# 1. parsing
# ---------------------------------------------------------------------------


class TestParseHelloRetryRequest:
    def test_group_only_key_share_is_accepted(self) -> None:
        info = w.parse_server_hello(_hrr_body(w.GROUP_X25519MLKEM768))
        assert info.is_hello_retry is True
        assert info.selected_group == w.GROUP_X25519MLKEM768
        assert info.server_pub_key is None
        assert info.selected_version == w.TLS_1_3
        assert info.cookie is None

    def test_cookie_is_captured(self) -> None:
        info = w.parse_server_hello(_hrr_body(w.GROUP_X25519MLKEM768, cookie=b"c00kie" * 5))
        assert info.cookie == b"c00kie" * 5

    def test_hrr_key_share_with_payload_is_rejected(self) -> None:
        exts = w._u16(w.EXT_SUPPORTED_VERSIONS) + w._vec16(w._u16(w.TLS_1_3))
        exts += w._u16(w.EXT_KEY_SHARE) + w._vec16(w._u16(w.GROUP_X25519) + w._vec16(b"\x00" * 32))
        body = (
            w._u16(w.TLS_1_2)
            + w.HRR_RANDOM
            + w._vec8(b"\x11" * 32)
            + w._u16(w.CIPHER_TLS13_AES_128_GCM_SHA256)
            + b"\x00"
            + w._vec16(exts)
        )
        with pytest.raises(w.TlsWireError, match="HRR key_share must be exactly 2 bytes"):
            w.parse_server_hello(body)

    def test_regular_server_hello_still_strict(self) -> None:
        exts = w._u16(w.EXT_SUPPORTED_VERSIONS) + w._vec16(w._u16(w.TLS_1_3))
        exts += w._u16(w.EXT_KEY_SHARE) + w._vec16(w._u16(w.GROUP_X25519))  # 2 bytes, not HRR
        body = (
            w._u16(w.TLS_1_2)
            + os.urandom(32)
            + w._vec8(b"\x11" * 32)
            + w._u16(w.CIPHER_TLS13_AES_128_GCM_SHA256)
            + b"\x00"
            + w._vec16(exts)
        )
        with pytest.raises(w.TlsWireError, match="key_share too short"):
            w.parse_server_hello(body)

    def test_pq_group_table(self) -> None:
        assert w.GROUP_NAMES[w.GROUP_MLKEM768] == "MLKEM768"
        assert w.GROUP_NAMES[w.GROUP_SECP256R1MLKEM768] == "SecP256r1MLKEM768"
        assert w.GROUP_X25519MLKEM768 in w.PQ_KEX_GROUPS
        assert w.GROUP_X25519 not in w.PQ_KEX_GROUPS


# ---------------------------------------------------------------------------
# 2./4. second ClientHello + hybrid secret (liboqs required)
# ---------------------------------------------------------------------------

needs_mlkem = pytest.mark.skipif(
    not w.HAVE_MLKEM, reason="liboqs-python with ML-KEM-768 not available"
)


class TestSecondClientHello:
    def test_first_client_hello_unchanged_shape(self) -> None:
        m = w.build_client_hello("example.test")
        entries = _parse_key_share_entries(m.handshake_message)
        assert [g for g, _ in entries] == [w.GROUP_X25519]
        assert len(entries[0][1]) == 32
        assert _ext(m.handshake_message, w.EXT_COOKIE) is None
        assert m.pq_group is None and m.mlkem_kem is None
        assert len(m.random_bytes) == 32 and len(m.session_id) == 32

    def test_unknown_pq_group_rejected(self) -> None:
        with pytest.raises(w.TlsWireError, match="cannot build key_share"):
            w.build_client_hello("example.test", pq_group=0x1234)
        with pytest.raises(w.TlsWireError, match="pq_only requires pq_group"):
            w.build_client_hello("example.test", pq_only=True)

    @needs_mlkem
    def test_ch2_repeats_ch1_and_adds_hybrid_share(self) -> None:
        ch1 = w.build_client_hello("example.test")
        ch2 = w.build_client_hello(
            "example.test",
            random_bytes=ch1.random_bytes,
            session_id=ch1.session_id,
            x25519_priv=ch1.x25519_priv,
            pq_group=w.GROUP_X25519MLKEM768,
            cookie=b"\xaa" * 40,
            with_x25519_share=False,
        )
        assert ch2.random_bytes == ch1.random_bytes
        assert ch2.session_id == ch1.session_id
        body2 = ch2.handshake_message[4:]
        assert body2[2:34] == ch1.random_bytes
        entries = _parse_key_share_entries(ch2.handshake_message)
        # RFC 8446 §4.2.8: only the demanded group after an HRR.
        assert [g for g, _ in entries] == [w.GROUP_X25519MLKEM768]
        hybrid = entries[0][1]
        assert len(hybrid) == w.MLKEM768_PUBLIC_KEY_LEN + w.X25519_KEY_LEN
        # The X25519 half is CH1's key, so the handshake secret stays bound to CH1.
        assert (
            hybrid[w.MLKEM768_PUBLIC_KEY_LEN :] == ch1.x25519_priv.public_key().public_bytes_raw()
        )
        cookie_ext = _ext(ch2.handshake_message, w.EXT_COOKIE)
        assert cookie_ext is not None and cookie_ext[2:] == b"\xaa" * 40
        assert ch2.mlkem_kem is not None and ch2.pq_group == w.GROUP_X25519MLKEM768

    @needs_mlkem
    def test_hybrid_shared_secret_matches_simulated_server(self) -> None:
        import oqs

        ch2 = w.build_client_hello("example.test", pq_group=w.GROUP_X25519MLKEM768)
        hybrid_share = _parse_key_share_entries(ch2.handshake_message)[0][1]
        client_mlkem_pub = hybrid_share[: w.MLKEM768_PUBLIC_KEY_LEN]
        client_x25519_pub = hybrid_share[w.MLKEM768_PUBLIC_KEY_LEN :]
        # Simulate the server side.
        server_kem = oqs.KeyEncapsulation("ML-KEM-768")
        ct, server_mlkem_ss = server_kem.encap_secret(client_mlkem_pub)
        server_x = X25519PrivateKey.generate()
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

        server_x_ss = server_x.exchange(X25519PublicKey.from_public_bytes(client_x25519_pub))
        server_share = ct + server_x.public_key().public_bytes_raw()
        assert len(server_share) == w.MLKEM768_CIPHERTEXT_LEN + w.X25519_KEY_LEN
        ss = w.hybrid_shared_secret_x25519mlkem768(ch2, server_share)
        assert ss == bytes(server_mlkem_ss) + server_x_ss
        assert len(ss) == 64
        with pytest.raises(w.TlsWireError, match="has length"):
            w.hybrid_shared_secret_x25519mlkem768(ch2, server_share[:-1])
        ch1 = w.build_client_hello("example.test")
        with pytest.raises(w.TlsWireError, match="no X25519MLKEM768 key material"):
            w.hybrid_shared_secret_x25519mlkem768(ch1, server_share)


@needs_mlkem
@pytest.mark.parametrize("group", [w.GROUP_SECP256R1MLKEM768, w.GROUP_MLKEM768])
def test_generic_hybrid_shared_secret_layouts(group: int) -> None:
    """ECDH-first layout for SecP256r1MLKEM768; KEM-only for MLKEM768
    (draft-ietf-tls-ecdhe-mlkem-05 §3, draft-ietf-tls-mlkem-11 §3)."""
    import oqs
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    spec = w.KEM_GROUP_SPECS[group]
    if not w.kem_available(spec.kem_alg):
        pytest.skip(spec.kem_alg)
    ch = w.build_client_hello("example.test", pq_group=group, with_x25519_share=False)
    entries = _parse_key_share_entries(ch.handshake_message)
    assert [g for g, _ in entries] == [group]
    share = entries[0][1]
    assert len(share) == spec.client_share_len
    if spec.ecdh is None:
        kem_pub = share
    else:
        ec_pub, kem_pub = share[: spec.ecdh_pub_len], share[spec.ecdh_pub_len :]
        assert ec_pub[0] == 0x04  # uncompressed point
    server_kem = oqs.KeyEncapsulation(spec.kem_alg)
    ct, kem_ss = server_kem.encap_secret(kem_pub)
    if spec.ecdh is None:
        server_share = ct
        expected = bytes(kem_ss)
    else:
        curve = ec.SECP256R1()
        srv = ec.generate_private_key(curve)
        peer = ec.EllipticCurvePublicKey.from_encoded_point(curve, ec_pub)
        ecdh_ss = srv.exchange(ec.ECDH(), peer)
        srv_pub = srv.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        server_share = srv_pub + ct
        expected = ecdh_ss + bytes(kem_ss)
    assert len(server_share) == spec.server_share_len
    assert w.hybrid_shared_secret(ch, server_share) == expected
    with pytest.raises(w.TlsWireError, match="has length"):
        w.hybrid_shared_secret(ch, server_share[:-1])


# ---------------------------------------------------------------------------
# 3. transcript prefix
# ---------------------------------------------------------------------------


def test_hrr_transcript_prefix_is_message_hash() -> None:
    ch1 = b"\x01\x00\x00\x05hello"
    prefix = w.hrr_transcript_prefix(ch1, "sha256")
    digest = hashlib.sha256(ch1).digest()
    assert prefix == bytes([w.HS_MESSAGE_HASH]) + b"\x00\x00\x20" + digest
    prefix384 = w.hrr_transcript_prefix(ch1, "sha384")
    assert prefix384[1:4] == b"\x00\x00\x30"


# ---------------------------------------------------------------------------
# 5. probe fallback without liboqs: HRR is evidence, not a failure
# ---------------------------------------------------------------------------


@pytest.fixture
def hrr_only_server() -> Iterator[int]:
    """TCP server that answers any ClientHello with an HRR demanding
    X25519MLKEM768 and then closes."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            with conn:
                conn.settimeout(2)
                try:
                    conn.recv(65536)  # ClientHello (ignored)
                except OSError:
                    continue
                body = _hrr_body(w.GROUP_X25519MLKEM768, cookie=b"srv-cookie")
                hs = w._u8(w.HS_SERVER_HELLO) + w._vec24(body)
                rec = w._u8(w.RECORD_HANDSHAKE) + w._u16(w.TLS_1_2) + w._vec16(hs)
                conn.sendall(rec)
                time.sleep(0.05)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        yield port
    finally:
        stop.set()
        t.join(timeout=2)
        srv.close()


def test_probe_reports_hrr_as_pq_evidence_without_liboqs(
    hrr_only_server: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Simulate a core-only install: no KEM available, so CH1 shares only
    # X25519 and the HRR cannot be answered with a second ClientHello.
    monkeypatch.setattr(w, "HAVE_MLKEM", False)
    monkeypatch.setattr(w, "kem_available", lambda _alg: False)
    res = NativeTlsProbe(timeout_seconds=3).probe(
        AuditTarget(host="127.0.0.1", port=hrr_only_server, protocol="tls")
    )
    assert res.status == "ok", res.error_detail
    assert res.key_exchange_group == "X25519MLKEM768"
    assert res.negotiated_protocol_version == "TLSv1.3"
    assert res.cipher_suite == "TLS_AES_128_GCM_SHA256"
    assert res.extras["hrr"] == "true"
    assert res.extras["handshake_completed"] == "false"
    assert "liboqs" in res.extras["note"]


def test_probe_hrr_for_unsupported_group_is_malformed(monkeypatch: pytest.MonkeyPatch) -> None:
    """A server demanding a group the probe cannot share (secp521r1): named failure."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve() -> None:
        conn, _ = srv.accept()
        with conn:
            conn.recv(65536)
            body = _hrr_body(w.GROUP_SECP521R1)
            hs = w._u8(w.HS_SERVER_HELLO) + w._vec24(body)
            conn.sendall(w._u8(w.RECORD_HANDSHAKE) + w._u16(w.TLS_1_2) + w._vec16(hs))
            time.sleep(0.05)

    threading.Thread(target=serve, daemon=True).start()
    try:
        res = NativeTlsProbe(timeout_seconds=3).probe(
            AuditTarget(host="127.0.0.1", port=port, protocol="tls")
        )
    finally:
        srv.close()
    assert res.status == "malformed"
    assert "secp521r1" in res.error_detail


# ---------------------------------------------------------------------------
# 6. end to end against OpenSSL >= 3.5 s_server preferring the hybrid group
# ---------------------------------------------------------------------------


def _find_pq_openssl() -> str | None:
    """An OpenSSL binary that knows X25519MLKEM768 (3.5+), or None."""
    candidates = [os.environ.get("QWASHED_TEST_OPENSSL", "")]
    candidates += [
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
    ]
    found = shutil.which("openssl")
    if found:
        candidates.append(found)
    for c in candidates:
        if c and Path(c).exists():
            try:
                out = subprocess.run(
                    [c, "list", "-tls-groups"], capture_output=True, text=True, timeout=10
                ).stdout
            except (OSError, subprocess.TimeoutExpired):
                continue
            if "X25519MLKEM768" in out:
                return c
    return None


_PQ_OPENSSL = _find_pq_openssl()
needs_pq_openssl = pytest.mark.skipif(
    _PQ_OPENSSL is None or not w.HAVE_MLKEM,
    reason="needs OpenSSL >= 3.5 (X25519MLKEM768) and liboqs-python",
)


def _write_self_signed(tmp_path: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    kp, cp = tmp_path / "key.pem", tmp_path / "cert.pem"
    kp.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return kp, cp


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_listening(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("s_server did not start")


@pytest.fixture
def openssl_server(tmp_path: Path):  # type: ignore[no-untyped-def]
    assert _PQ_OPENSSL is not None
    kp, cp = _write_self_signed(tmp_path)

    def start(groups: str, tls_version_flag: str | None) -> tuple[subprocess.Popen[bytes], int]:
        port = _free_port()
        proc = subprocess.Popen(
            [
                _PQ_OPENSSL,
                "s_server",
                "-accept",
                str(port),
                "-cert",
                str(cp),
                "-key",
                str(kp),
                tls_version_flag or "-tls1_3",
                "-groups",
                groups,
                "-www",
                "-quiet",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        _wait_listening(port)
        return proc, port

    procs: list[subprocess.Popen[bytes]] = []

    def factory(groups: str, tls_version_flag: str | None = None) -> int:
        proc, port = start(groups, tls_version_flag)
        procs.append(proc)
        return port

    yield factory
    for p in procs:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()


@needs_pq_openssl
def test_hybrid_preferring_server_negotiates_directly(openssl_server) -> None:  # type: ignore[no-untyped-def]
    """Browser-like CH1 shares X25519MLKEM768 and X25519; a server that prefers
    the hybrid takes it directly — no HelloRetryRequest needed."""
    port = openssl_server("X25519MLKEM768/X25519")
    res = NativeTlsProbe(timeout_seconds=5).probe(
        AuditTarget(host="127.0.0.1", port=port, protocol="tls")
    )
    assert res.status == "ok", res.error_detail
    assert res.key_exchange_group == "X25519MLKEM768"
    assert res.negotiated_protocol_version == "TLSv1.3"
    assert "hrr" not in res.extras
    assert res.extras.get("client_hello") == "browser-like"
    assert res.extras.get("handshake_completed") == "true"
    assert res.extras.get("pq_capable") == "true"
    assert res.signature_algorithm  # Certificate was decrypted and read
    assert res.public_key_algorithm_family == "ec"


@needs_pq_openssl
@pytest.mark.parametrize(
    "group_name",
    ["SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024"],
)
def test_hrr_to_other_pq_groups_completes_handshake(openssl_server, group_name: str) -> None:  # type: ignore[no-untyped-def]
    """Groups we advertise but do not share in CH1: the server HRRs to them and
    the probe answers with the right share layout (ECDH-first for the NIST
    hybrids, ML-KEM-first for X25519MLKEM768, KEM-only for pure ML-KEM)."""
    spec = next(sp for sp in w.KEM_GROUP_SPECS.values() if sp.name == group_name)
    if not w.kem_available(spec.kem_alg):
        pytest.skip(f"liboqs lacks {spec.kem_alg}")
    port = openssl_server(f"{group_name}/X25519")
    res = NativeTlsProbe(timeout_seconds=5).probe(
        AuditTarget(host="127.0.0.1", port=port, protocol="tls")
    )
    assert res.status == "ok", res.error_detail
    assert res.key_exchange_group == group_name
    assert res.extras.get("hrr") == "true"
    assert res.extras.get("hrr_requested_group") == group_name
    assert res.extras.get("handshake_completed") == "true"
    assert res.extras.get("pq_capable") == "true"
    assert res.signature_algorithm


@needs_pq_openssl
@pytest.mark.parametrize(
    ("groups", "kex"), [("prime256v1/X25519", "secp256r1"), ("secp384r1/X25519", "secp384r1")]
)
def test_hrr_to_nist_curve_completes_with_ecdhe_share(
    openssl_server, groups: str, kex: str
) -> None:  # type: ignore[no-untyped-def]
    port = openssl_server(groups)
    res = NativeTlsProbe(timeout_seconds=5).probe(
        AuditTarget(host="127.0.0.1", port=port, protocol="tls")
    )
    assert res.status == "ok", res.error_detail
    assert res.key_exchange_group == kex
    assert res.extras.get("hrr") == "true"
    assert res.extras.get("handshake_completed") == "true"
    assert res.signature_algorithm


@needs_pq_openssl
def test_classical_preferring_but_capable_server(openssl_server) -> None:  # type: ignore[no-untyped-def]
    """Server prefers X25519 when offered both shares (lab KX-03 shape):
    browser-like outcome is classical, but the capability probe shows it
    CAN do hybrid when offered only X25519MLKEM768."""
    # "/" makes X25519 its own first preference tuple: the server takes our
    # X25519 share and never looks at the hybrid (lab KX-03). A single tuple
    # "X25519:X25519MLKEM768" would follow CLIENT preference and pick the hybrid.
    port = openssl_server("X25519/X25519MLKEM768")
    res = NativeTlsProbe(timeout_seconds=5).probe(
        AuditTarget(host="127.0.0.1", port=port, protocol="tls")
    )
    assert res.status == "ok", res.error_detail
    assert res.key_exchange_group == "X25519"
    assert "hrr" not in res.extras
    assert res.extras.get("pq_capable") == "true"
    assert res.extras.get("pq_capable_group") == "X25519MLKEM768"
    assert res.signature_algorithm


@needs_pq_openssl
def test_classical_only_server_is_not_hybrid_capable(openssl_server) -> None:  # type: ignore[no-untyped-def]
    port = openssl_server("X25519:prime256v1")
    res = NativeTlsProbe(timeout_seconds=5).probe(
        AuditTarget(host="127.0.0.1", port=port, protocol="tls")
    )
    assert res.status == "ok", res.error_detail
    assert res.key_exchange_group == "X25519"
    assert res.extras.get("pq_capable") == "false"


@needs_pq_openssl
def test_capability_probe_can_be_disabled(openssl_server) -> None:  # type: ignore[no-untyped-def]
    port = openssl_server("X25519:prime256v1")
    res = NativeTlsProbe(timeout_seconds=5, capability_probe=False).probe(
        AuditTarget(host="127.0.0.1", port=port, protocol="tls")
    )
    assert res.status == "ok", res.error_detail
    assert "pq_capable" not in res.extras


# ---------------------------------------------------------------------------
# 7. certificate-OID signature names must classify (second blind spot)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("ecdsa-with-SHA256", "classical"),
        ("sha256WithRSAEncryption", "classical"),
        ("rsassa-pss", "classical"),
        ("ed25519", "classical"),
        ("id-ml-dsa-65", "pq_only"),
        ("oid:1.2.3.4", "unknown"),
    ],
)
def test_cert_oid_signature_names_classify(name: str, expected: str) -> None:
    """NativeTlsProbe reports the leaf certificate's signature OID friendly
    name; the table must know those names or every TLS 1.3 result is
    ``unknown`` (fail-closed ``_combine``)."""
    from qwashed.audit.classifier import classify_algorithm

    assert classify_algorithm(protocol="tls", field="signature", name=name) == expected


def test_every_cert_sig_friendly_name_is_in_the_table() -> None:
    from qwashed.audit.classifier import classify_algorithm

    for oid, friendly in w.CERT_SIG_ALGO_NAMES.items():
        cat = classify_algorithm(protocol="tls", field="signature", name=friendly)
        assert cat != "unknown", f"{friendly} ({oid}) not classified"
