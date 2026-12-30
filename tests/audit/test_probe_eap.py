# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mark Eatherly
"""Tests for :mod:`qwashed.audit.probe_eap` (Qwashed v0.2 §3.10).

Three layers:

1. Pure framing: RADIUS encode/decode and both authenticators, including
   tamper detection; the draft-ietf-emu-pqc-eap-tls verdict function.
2. A recorded ServerHello from the lab record (FreeRADIUS 3.2.8 /
   OpenSSL 3.5.5, 2026-12-29) proving the wire parser reads
   X25519MLKEM768 out of a real hybrid negotiation. The bytes are real;
   nothing else about that lab is replayed here.
3. A loopback fake RADIUS + EAP-TLS server (UDP, threaded, TLS served by
   the stdlib ``ssl`` module through memory BIOs) exercising the whole
   probe: TLS 1.3 and TLS 1.2 paths, fragmentation in both directions,
   identity rejection, wrong shared secret, unreachable port, and the
   fail-closed configuration errors. No traffic leaves the host.

The negotiated group on the loopback server depends on the interpreter's
OpenSSL: 3.5+ negotiates X25519MLKEM768, older builds X25519. Assertions
accept either and check the compliance verdict is *consistent* with what
the probe's own ClientHello offered (fail-closed when no PQ group was
offered).
"""

from __future__ import annotations

import datetime
import socket
import ssl
import struct
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import ClassVar

import pytest

from qwashed.audit import _tls_wire as _w
from qwashed.audit.classifier import classify
from qwashed.audit.probe import build_default_probe
from qwashed.audit.probe_eap import (
    ATTR_EAP_MESSAGE,
    ATTR_STATE,
    EAP_FAILURE,
    EAP_REQUEST,
    EAP_RESPONSE,
    EAP_SUCCESS,
    EAP_TYPE_IDENTITY,
    EAP_TYPE_TLS,
    RAD_ACCESS_ACCEPT,
    RAD_ACCESS_CHALLENGE,
    RAD_ACCESS_REJECT,
    RAD_ACCESS_REQUEST,
    TLS_FLAG_L,
    TLS_FLAG_M,
    TLS_FLAG_S,
    EapTlsProbe,
    compliance_verdict,
    decode_radius,
    encode_radius,
    message_authenticator,
    response_authenticator,
)
from qwashed.audit.profile_loader import load_profile
from qwashed.audit.roadmap import build_roadmap
from qwashed.audit.schemas import AuditTarget, ProbeResult
from qwashed.audit.scoring import score_finding

SECRET = b"testing123"
ENV = "QWASHED_TEST_RADIUS_SECRET"

# ---------------------------------------------------------------------------
# 1. Framing
# ---------------------------------------------------------------------------


class TestRadiusFraming:
    def test_request_round_trip_and_message_authenticator(self) -> None:
        req_auth = bytes(range(16))
        pkt = encode_radius(
            RAD_ACCESS_REQUEST,
            7,
            req_auth,
            [(1, b"alice"), (79, b"\x02\x01\x00\x0a\x01alice")],
            secret=SECRET,
        )
        parsed = decode_radius(pkt)
        assert parsed.code == RAD_ACCESS_REQUEST
        assert parsed.ident == 7
        assert parsed.authenticator == req_auth
        assert parsed.get(1) == b"alice"
        assert parsed.eap_message().startswith(b"\x02\x01")
        # Recompute the Message-Authenticator over the packet with MA zeroed.
        ma = parsed.get(80)
        assert ma is not None and len(ma) == 16
        idx = pkt.index(ma)
        zeroed = pkt[:idx] + b"\x00" * 16 + pkt[idx + 16 :]
        assert message_authenticator(zeroed, SECRET) == ma

    def test_response_authenticator_binds_request(self) -> None:
        req_auth = b"\x11" * 16
        resp = encode_radius(
            RAD_ACCESS_CHALLENGE,
            9,
            b"\x00" * 16,
            [(ATTR_STATE, b"s1")],
            secret=SECRET,
            request_authenticator=req_auth,
        )
        parsed = decode_radius(resp)
        assert parsed.authenticator == response_authenticator(resp, req_auth, SECRET)
        # Different secret -> different authenticator (what the probe calls "refused").
        assert parsed.authenticator != response_authenticator(resp, req_auth, b"other")

    def test_decode_rejects_short_and_inconsistent(self) -> None:
        from qwashed.audit.probe_eap import _RadiusError

        with pytest.raises(_RadiusError):
            decode_radius(b"\x01\x02\x00")
        bad = struct.pack("!BBH", 1, 1, 40) + b"\x00" * 16  # claims 40 bytes, has 20
        with pytest.raises(_RadiusError):
            decode_radius(bad)
        trunc_attr = (
            struct.pack("!BBH", 1, 1, 23) + b"\x00" * 16 + b"\x01\x09\x41"
        )  # attr len 9 > remaining
        with pytest.raises(_RadiusError):
            decode_radius(trunc_attr)

    def test_attribute_value_cap(self) -> None:
        with pytest.raises(ValueError):
            encode_radius(1, 1, b"\x00" * 16, [(1, b"x" * 254)], secret=SECRET)


class TestComplianceVerdict:
    PQ: ClassVar[list[int]] = [_w.GROUP_X25519MLKEM768, _w.GROUP_X25519]
    CLASSICAL: ClassVar[list[int]] = [_w.GROUP_X25519, _w.GROUP_SECP256R1]

    def test_pass(self) -> None:
        v = compliance_verdict(
            version_str="TLSv1.3", group_name="X25519MLKEM768", offered_groups=self.PQ
        )
        assert v == "draft-04:pass"

    def test_fail_version(self) -> None:
        v = compliance_verdict(version_str="TLSv1.2", group_name="X25519", offered_groups=self.PQ)
        assert v == "draft-04:fail:tls_version"

    def test_fail_classical_when_pq_was_offered(self) -> None:
        v = compliance_verdict(
            version_str="TLSv1.3", group_name="secp256r1", offered_groups=self.PQ
        )
        assert v == "draft-04:fail:classical_group"

    def test_unknown_when_probe_could_not_offer_pq(self) -> None:
        v = compliance_verdict(
            version_str="TLSv1.3", group_name="X25519", offered_groups=self.CLASSICAL
        )
        assert v == "draft-04:unknown:probe_tls_stack_offered_no_pq_group"

    def test_unknown_without_negotiation(self) -> None:
        assert compliance_verdict(version_str="", group_name="", offered_groups=[]).startswith(
            "draft-04:unknown"
        )


# ---------------------------------------------------------------------------
# 2. Recorded hybrid ServerHello (lab record, 2026-12-29)
# ---------------------------------------------------------------------------

#: ServerHello handshake-message body sent by FreeRADIUS 3.2.8 (OpenSSL
#: 3.5.5) inside EAP-TLS to a client offering X25519MLKEM768 + X25519 key
#: shares. 1,206 bytes: the server's hybrid key_share is 1,120 bytes
#: (ML-KEM-768 ciphertext 1,088 + X25519 32).
RECORDED_HYBRID_SERVER_HELLO_HEX = (
    "0303ae08732bc1a84deac829ffe943c50f6d806c452ad8ec4534d8b3223fc624375b203cacf1415bfbd264fc"
    "d982486bc78d54b55e9f5ee6b664203034f8e032453930130200046e002b000203040033046411ec0460267d"
    "06b7a1f3c21ec0cbd56e704d5a1e80037547b7fdab85edabac36a6fdd94c50e8a72639feafec481eb91bdc7d"
    "87cbc0bda7b15796be3ab5be7abc72c8f0da9bc714db7af7c0ddd1c88a7845d3d8ceb2cb4e6b4d6f10d70224"
    "698f774c0e87e8359cd30fa2ad6ef039257a6c9f492f7d194187b04a4f3b1e0d65802a798997bae2327421aa"
    "dca6894e37121c0c4862fb518b6cea7faccaee1c8506a2ea424cc849431a1601dd7230d831d1da5279023a7d"
    "5957fa25f117d116246477b041f289371ff6636c2d0d728ec05551cbd83cd2a16e07e5c1cf365b51efb40189"
    "1ee2ba7d5f18e6927033491e67e73205673a97167f2e1109669314b4e52cd65915ffb55b905b39fc8c982686"
    "a042f1daecdafaf988adeb908823c177b3a19cef3a44e7310cca1bbdfb4cc9cda7c8a1eac5d8787c7a70e5fd"
    "df754ac505e1ad0511e37c80391dc560dd481b58e6b621570d9af6292b7e930ecfe269eac58795f20005f937"
    "b0cb4c9469ab73ffbbab015b1bba59b21529c95dfbc81d1e41d82e8a904d6c59fef373cef2acb559e096d2b1"
    "1c03c91351cae5ae54a2f8cf8b266ff6ab0581a5b4d4cc0b53c3af29ff3bfd46238d4d6f50b9d28c83e00190"
    "a5a95f1ca20a95eb1b2ea42cd88d47d75a5de0e528d3bf7bac61b69ddf5339c2305dab567fd0c63614e3360b"
    "3d96eca76960aa3e26b61ef10b4d1d898ffe51282ea84c3d7794538be2ea6e960db6e0f679758849cb59c91a"
    "4e601126e849bc3f4a478ebc7844b3dfda6ec6ec2c8879b3089ccd12e59baf1645abfbb3b2110c01072572f2"
    "cc3f525a5d2154ee20e78352273df4d6dc2b0e9ee748e97d9e573b3c6a32de59465866e4aab22d3ec915ba3f"
    "2998537b0cfb9288d03de57a8422a764718ec76e6eeab34b187a5cce0938aa7ba1854217b4f96c46949a8e47"
    "38f6fbc9e400e6903b83333b3335bad04df8ef8dff26b488cbedcb0cf2b2a681d58276aab1f88429fd58ef99"
    "3d3daddec85462d2f8881d8855ab2741938b137197f89da9f185926c7992c925796b1b7f2ba279b1a9425b92"
    "4c5ef7fe6d4c0f1e82c6c7e1d2f6ab55af37b68c069272773876aa1616b565166d0cd718690af3faaba25895"
    "692e9e10d7b594f81aa5abbd702235c7bfd6b3292b026ae5521a774e03dd9bad86ce6ed805aefe6fe5b375c1"
    "35c5575f81b641595efd3457b14b018e64230756a368bb2e70b5c55382ec7993aab8bede888fc7ea2687e2a4"
    "947b7c70097f5215cf3ca49a4e884d178ef721a624392ee8416c6c100c7aeb9ca3ddbbb6146c22bbb655a2c6"
    "2cfa604b2626a14bc5519d372409c0de1d8a9abec3f34b526420694066e0ee3d9fe1ed8eeeb4b11c36534fbd"
    "f89a44d65a84d586f50eea35d8a06fbdef2ba9bb571005018c05b6131cdb209df10375f9b96cfeec988cff3a"
    "d28d6c091e6e02c5e55f54723a392390cea8297ec5acc2a56f7046486066d2bf26e66ea3f4467d58b66384eb"
    "a847b49f0c3e3c0aa110a58891f40d08b2b62958dd39c4bc684b3ef2da3bfa482d981a2eb42ddb097ee3079b"
    "f28a0627ca5c71075968b0123dfd2c214265"
)


class TestRecordedHybridServerHello:
    def test_parses_to_x25519mlkem768_tls13(self) -> None:
        body = bytes.fromhex(RECORDED_HYBRID_SERVER_HELLO_HEX)
        assert len(body) == 1206
        info = _w.parse_server_hello(body)
        assert info.selected_version == 0x0304
        assert info.selected_group == _w.GROUP_X25519MLKEM768
        assert info.cipher_suite == 0x1302
        assert not info.is_hello_retry
        assert info.server_pub_key is not None and len(info.server_pub_key) == 1120
        verdict = compliance_verdict(
            version_str="TLSv1.3",
            group_name=_w.GROUP_NAMES[info.selected_group],
            offered_groups=[_w.GROUP_X25519MLKEM768, _w.GROUP_X25519],
        )
        assert verdict == "draft-04:pass"


# ---------------------------------------------------------------------------
# 3. Loopback fake RADIUS + EAP-TLS server
# ---------------------------------------------------------------------------


def _self_signed_rsa(tmp_path: Path) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "radius.qwashed.test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "radius.crt"
    key_path = tmp_path / "radius.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


class FakeRadiusEapServer:
    """Minimal RADIUS authenticator speaking EAP-TLS over Access-Challenge.

    ``mode``: ``"tls13"`` (default), ``"tls12"`` (server caps at 1.2),
    ``"reject_identity"`` (Access-Reject to the first request),
    ``"fail_after_hello"`` (EAP-Failure once the ClientHello arrives,
    before any ServerHello), ``"wrong_secret"`` (answers with a different
    secret so the probe's authenticator checks fail).
    """

    FRAG = 900

    def __init__(self, certfile: str, keyfile: str, *, mode: str = "tls13") -> None:
        self.mode = mode
        self.secret = b"wrongsecret" if mode == "wrong_secret" else SECRET
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(certfile, keyfile)
        if mode == "tls12":
            self.ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self.requests_seen = 0
        self._reset_session()

    def _reset_session(self) -> None:
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = self.ctx.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.rx = bytearray()
        self.pending = bytearray()
        self.pending_total = 0
        self.eap_id = 1
        self.done = False

    def start(self) -> FakeRadiusEapServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=3)
        self.sock.close()

    # -- helpers --

    def _reply(self, req, code: int, eap: bytes | None, addr) -> None:
        attrs = []
        if eap is not None:
            attrs += [(ATTR_EAP_MESSAGE, eap[i : i + 253]) for i in range(0, len(eap), 253)]
        if code == RAD_ACCESS_CHALLENGE:
            attrs.append((ATTR_STATE, b"qwashed-fake-state"))
        pkt = encode_radius(
            code,
            req.ident,
            b"\x00" * 16,
            attrs,
            secret=self.secret,
            request_authenticator=req.authenticator,
        )
        self.sock.sendto(pkt, addr)

    def _eap_req_tls(self, flags: int, data: bytes, total: int | None = None) -> bytes:
        self.eap_id = (self.eap_id + 1) % 256
        body = bytes([EAP_TYPE_TLS, flags])
        if flags & TLS_FLAG_L:
            body += struct.pack("!I", total if total is not None else len(data))
        return (
            struct.pack("!BBH", EAP_REQUEST, self.eap_id, 4 + len(body) + len(data)) + body + data
        )

    def _send_next_fragment(self, req, addr) -> None:
        first = len(self.pending) == self.pending_total
        chunk = bytes(self.pending[: self.FRAG])
        del self.pending[: self.FRAG]
        flags = TLS_FLAG_M if self.pending else 0
        if first and flags:
            self._reply(
                req,
                RAD_ACCESS_CHALLENGE,
                self._eap_req_tls(flags | TLS_FLAG_L, chunk, self.pending_total),
                addr,
            )
        else:
            self._reply(req, RAD_ACCESS_CHALLENGE, self._eap_req_tls(flags, chunk), addr)

    def _pump(self) -> None:
        if not self.done:
            try:
                self.tls.do_handshake()
                self.done = True
            except ssl.SSLWantReadError:
                pass
        out = self.outgoing.read()
        if out:
            self.pending.extend(out)
            self.pending_total = len(self.pending)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(8192)
            except TimeoutError:
                continue
            self.requests_seen += 1
            req = decode_radius(data)
            eap = req.eap_message()
            if len(eap) < 4:
                continue
            code, _ident, _ln = struct.unpack("!BBH", eap[:4])
            body = eap[4:]
            etype = body[0] if body else None
            if etype == EAP_TYPE_IDENTITY:
                self._reset_session()
                if self.mode == "reject_identity":
                    self._reply(
                        req, RAD_ACCESS_REJECT, struct.pack("!BBH", EAP_FAILURE, 1, 4), addr
                    )
                    continue
                self._reply(req, RAD_ACCESS_CHALLENGE, self._eap_req_tls(TLS_FLAG_S, b""), addr)
                continue
            if etype != EAP_TYPE_TLS or code != EAP_RESPONSE:
                continue
            flags = body[1]
            tls_data = body[2:]
            if flags & TLS_FLAG_L:
                tls_data = tls_data[4:]
            if not tls_data and not (flags & TLS_FLAG_M):
                # Client ACK: send our next fragment, or finish.
                if self.pending:
                    self._send_next_fragment(req, addr)
                elif self.done:
                    self._reply(
                        req,
                        RAD_ACCESS_ACCEPT,
                        struct.pack("!BBH", EAP_SUCCESS, self.eap_id + 1, 4),
                        addr,
                    )
                else:
                    self._reply(
                        req,
                        RAD_ACCESS_REJECT,
                        struct.pack("!BBH", EAP_FAILURE, self.eap_id + 1, 4),
                        addr,
                    )
                continue
            self.rx.extend(tls_data)
            if flags & TLS_FLAG_M:
                self._reply(req, RAD_ACCESS_CHALLENGE, self._eap_req_tls(0, b""), addr)  # ACK
                continue
            if self.mode == "fail_after_hello":
                self._reply(
                    req,
                    RAD_ACCESS_REJECT,
                    struct.pack("!BBH", EAP_FAILURE, self.eap_id + 1, 4),
                    addr,
                )
                continue
            self.incoming.write(bytes(self.rx))
            self.rx.clear()
            try:
                self._pump()
            except ssl.SSLError:
                self._reply(
                    req,
                    RAD_ACCESS_REJECT,
                    struct.pack("!BBH", EAP_FAILURE, self.eap_id + 1, 4),
                    addr,
                )
                continue
            if self.pending:
                self._send_next_fragment(req, addr)
            elif self.done:
                self._reply(
                    req,
                    RAD_ACCESS_ACCEPT,
                    struct.pack("!BBH", EAP_SUCCESS, self.eap_id + 1, 4),
                    addr,
                )
            else:
                self._reply(req, RAD_ACCESS_CHALLENGE, self._eap_req_tls(0, b""), addr)


@pytest.fixture
def rsa_cert(tmp_path: Path) -> tuple[str, str]:
    return _self_signed_rsa(tmp_path)


@pytest.fixture
def secret_env(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv(ENV, SECRET.decode())
    return ENV


def _server(rsa_cert: tuple[str, str], mode: str) -> Iterator[FakeRadiusEapServer]:
    srv = FakeRadiusEapServer(*rsa_cert, mode=mode).start()
    try:
        yield srv
    finally:
        srv.stop()


@pytest.fixture
def tls13_server(rsa_cert):  # type: ignore[no-untyped-def]
    yield from _server(rsa_cert, "tls13")


@pytest.fixture
def tls12_server(rsa_cert):  # type: ignore[no-untyped-def]
    yield from _server(rsa_cert, "tls12")


def _target(port: int) -> AuditTarget:
    return AuditTarget(host="127.0.0.1", port=port, protocol="eap", secret_env=ENV, label="fake")


def _check_verdict_consistent(result: ProbeResult) -> None:
    offered = result.extras["client_offered_groups"].split(",")
    offered_pq = any(
        g
        in {
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024",
            "MLKEM512",
            "MLKEM768",
            "MLKEM1024",
        }
        for g in offered
    )
    verdict = result.extras["ietf_emu_pqc_eap_tls"]
    if result.negotiated_protocol_version != "TLSv1.3":
        assert verdict == "draft-04:fail:tls_version"
    elif result.key_exchange_group in {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}:
        assert verdict == "draft-04:pass"
    elif offered_pq:
        assert verdict == "draft-04:fail:classical_group"
    else:
        assert verdict == "draft-04:unknown:probe_tls_stack_offered_no_pq_group"


class TestEapTlsProbeLoopback:
    def test_tls13_full_exchange(self, tls13_server, secret_env) -> None:  # type: ignore[no-untyped-def]
        res = EapTlsProbe(timeout_seconds=3.0).probe(_target(tls13_server.port))
        assert res.status == "ok", res.error_detail
        assert res.negotiated_protocol_version == "TLSv1.3"
        assert res.key_exchange_group in _w.GROUP_NAMES.values()
        assert res.extras["key_exchange_group_source"] == "tls13_server_hello_key_share"
        assert res.cipher_suite.startswith("TLS_")
        assert res.signature_algorithm == "sha256WithRSAEncryption"
        assert res.public_key_algorithm_family == "rsa"
        assert res.public_key_bits == 2048
        assert res.cert_not_after is not None
        assert res.aead is True
        assert res.extras["handshake_completed"] == "true"
        assert res.extras["eap_outcome"] == "access-accept"
        assert res.extras["eap_first_method_offered"] == "13"
        assert res.extras["eap_nak_sent"] == "false"
        assert res.extras["certificate_source"] == "tls_stack_after_handshake"
        assert int(res.extras["radius_rounds"]) >= 4  # identity, start, >=1 frag ack, final
        _check_verdict_consistent(res)

    def test_tls12_reads_group_and_chain_from_plaintext(self, tls12_server, secret_env) -> None:  # type: ignore[no-untyped-def]
        res = EapTlsProbe(timeout_seconds=3.0).probe(_target(tls12_server.port))
        assert res.status == "ok", res.error_detail
        assert res.negotiated_protocol_version == "TLSv1.2"
        assert res.extras["key_exchange_group_source"] == "tls12_server_key_exchange"
        assert res.key_exchange_group in {"X25519", "secp256r1", "secp384r1", "secp521r1", "X448"}
        assert res.signature_algorithm == "sha256WithRSAEncryption"
        assert res.public_key_bits == 2048
        assert res.extras["ietf_emu_pqc_eap_tls"] == "draft-04:fail:tls_version"
        assert res.extras["eap_outcome"] == "access-accept"

    def test_reject_identity_is_refused(self, rsa_cert, secret_env) -> None:  # type: ignore[no-untyped-def]
        srv = FakeRadiusEapServer(*rsa_cert, mode="reject_identity").start()
        try:
            res = EapTlsProbe(timeout_seconds=3.0).probe(_target(srv.port))
        finally:
            srv.stop()
        assert res.status == "refused"
        assert "before a TLS ServerHello" in res.error_detail
        assert res.extras["eap_outcome"] == "access-reject"

    def test_failure_after_client_hello_is_refused(self, rsa_cert, secret_env) -> None:  # type: ignore[no-untyped-def]
        srv = FakeRadiusEapServer(*rsa_cert, mode="fail_after_hello").start()
        try:
            res = EapTlsProbe(timeout_seconds=3.0).probe(_target(srv.port))
        finally:
            srv.stop()
        assert res.status == "refused"
        assert res.key_exchange_group == ""
        # The probe did send its ClientHello; the offer is recorded even on refusal.
        assert res.extras["client_offered_groups"]

    def test_wrong_secret_is_refused_with_authenticator_mismatch(
        self, rsa_cert, secret_env
    ) -> None:  # type: ignore[no-untyped-def]
        srv = FakeRadiusEapServer(*rsa_cert, mode="wrong_secret").start()
        try:
            res = EapTlsProbe(timeout_seconds=3.0).probe(_target(srv.port))
        finally:
            srv.stop()
        assert res.status == "refused"
        assert "Authenticator mismatch" in res.error_detail

    def test_unreachable_port(self, secret_env) -> None:  # type: ignore[no-untyped-def]
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()  # nothing listens here now
        res = EapTlsProbe(timeout_seconds=0.2).probe(_target(port))
        assert res.status == "unreachable"
        assert "no RADIUS response" in res.error_detail

    def test_missing_secret_env_is_malformed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv(ENV, raising=False)
        res = EapTlsProbe().probe(_target(1812))
        assert res.status == "malformed"
        assert ENV in res.error_detail
        assert SECRET.decode() not in res.error_detail

    def test_wrong_protocol_is_malformed(self) -> None:
        res = EapTlsProbe().probe(AuditTarget(host="127.0.0.1", port=443, protocol="tls"))
        assert res.status == "malformed"

    def test_secret_never_in_result(self, tls13_server, secret_env) -> None:  # type: ignore[no-untyped-def]
        res = EapTlsProbe(timeout_seconds=3.0).probe(_target(tls13_server.port))
        dumped = res.model_dump_json()
        assert SECRET.decode() not in dumped


# ---------------------------------------------------------------------------
# Schema, classifier, roadmap, pipeline wiring
# ---------------------------------------------------------------------------


class TestWiring:
    def test_schema_requires_secret_env_for_eap(self) -> None:
        with pytest.raises(Exception):
            AuditTarget(host="r", port=1812, protocol="eap")
        AuditTarget(host="r", port=1812, protocol="eap", secret_env="X")

    def test_schema_rejects_secret_env_elsewhere(self) -> None:
        with pytest.raises(Exception):
            AuditTarget(host="r", port=443, protocol="tls", secret_env="X")

    def test_classifier_uses_tls_tables_and_labels_eap(self) -> None:
        target = AuditTarget(host="r", port=1812, protocol="eap", secret_env="X")
        probe = ProbeResult(
            target=target,
            status="ok",
            negotiated_protocol_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            key_exchange_group="X25519MLKEM768",
            signature_algorithm="sha256WithRSAEncryption",
            extras={"ietf_emu_pqc_eap_tls": "draft-04:pass"},
        )
        finding = classify(probe)
        assert finding.category == "hybrid_pq"
        assert finding.rationale.startswith("EAP-TLS kex=")
        assert "draft-04:pass" in finding.rationale
        scored = score_finding(finding, load_profile("default"))
        steps = build_roadmap(scored)
        assert any("supplicants actually offer" in s for s in steps)

    def test_classifier_classical_eap(self) -> None:
        target = AuditTarget(host="r", port=1812, protocol="eap", secret_env="X")
        probe = ProbeResult(
            target=target,
            status="ok",
            negotiated_protocol_version="TLSv1.2",
            cipher_suite="TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            key_exchange_group="X25519",
            signature_algorithm="sha256WithRSAEncryption",
        )
        finding = classify(probe)
        assert finding.category == "classical"
        steps = build_roadmap(score_finding(finding, load_profile("default")))
        assert any("Enable TLS 1.3 for EAP" in s for s in steps)

    def test_default_multiplex_routes_eap(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv(ENV, raising=False)
        mp = build_default_probe(timeout_seconds=0.1)
        res = mp.probe(AuditTarget(host="127.0.0.1", port=1812, protocol="eap", secret_env=ENV))
        assert res.status == "malformed"  # routed to EapTlsProbe, which fails closed on the env var
        assert ENV in res.error_detail
