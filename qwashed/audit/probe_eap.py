# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mark Eatherly
"""RADIUS / EAP-TLS probe for the Qwashed HNDL auditor (v0.2 §3.10).

What it measures
----------------
Enterprise Wi-Fi (WPA2/WPA3-Enterprise, 802.1X) authenticates clients
through an EAP conversation with a RADIUS server. Every widely deployed
EAP method -- EAP-TLS, PEAP, EAP-TTLS, EAP-FAST, TEAP -- carries a TLS
handshake inside EAP, and the server reveals its TLS version, key-exchange
group, cipher suite and certificate in its first flight, **before** it
learns whether the peer holds valid credentials. This probe plays the
network-access-server-plus-supplicant role (the same role as
``eapol_test``), starts EAP-TLS with no client certificate, reads those
facts off the wire, and lets the server reject it.

The negotiated key-exchange group is read from the plaintext handshake
(TLS 1.3 ``ServerHello.key_share``; TLS 1.2 ``ServerKeyExchange``), not
from a library accessor, so the observation does not depend on which
Python / OpenSSL pairing is installed. The library's own view is recorded
alongside for cross-check.

Compliance view
---------------
``extras["ietf_emu_pqc_eap_tls"]`` states whether the observed negotiation
meets the normative requirement of draft-ietf-emu-pqc-eap-tls (-04,
2026-10-30): TLS 1.3 **and** a post-quantum or PQ/T hybrid key agreement
group. Values are ``"draft-04:pass"``, ``"draft-04:fail:tls_version"``,
``"draft-04:fail:classical_group"``, or ``"draft-04:unknown:..."`` when
this probe's own TLS stack could not offer a PQ group (fail-closed: a
classical result against a classical-only offer proves nothing).

What it needs
-------------
The RADIUS shared secret for the target server, supplied through the
environment variable named in :attr:`AuditTarget.secret_env`. This is the
operator's vantage point: anyone who can register a NAS can run it. It is
NOT an over-the-air scan and does not need, or touch, any Wi-Fi radio.

Hard guarantees
---------------
* Never raises on a network or protocol error: returns ``status`` of
  ``"unreachable"`` (no RADIUS answer), ``"refused"`` (authenticator
  mismatch, i.e. wrong secret; or the server ended EAP before a
  ServerHello), or ``"malformed"`` (framing error / config error).
* Never writes the shared secret anywhere. ``error_detail`` and
  ``extras`` carry names and counts only.
* Bounded: at most :data:`MAX_RADIUS_ROUNDS` request/response rounds,
  at most :data:`MAX_TLS_BYTES` of TLS data per direction.
* Does not validate the server certificate (``CERT_NONE``): this is a
  posture probe, not a trust evaluator. The leaf is described, not
  trusted.

Evidence class
--------------
Live exchange with the RADIUS server named in the target. The lab record
behind this module is
``subvurs/commercialization/opportunity_path_e_pq_wifi/SPIKE_EAPTLS_PROBE_20261229.md``
(FreeRADIUS 3.2.8 / OpenSSL 3.5.5: hybrid, classical-pinned and TLS 1.2
arms, plus a full Access-Accept with a client certificate).
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import secrets
import socket
import ssl
import struct
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Final

from qwashed.audit import _tls_wire as _w
from qwashed.audit.probe import DEFAULT_TIMEOUT_SECONDS, _classify_tls_aead
from qwashed.audit.probe_base import Probe
from qwashed.audit.schemas import AuditTarget, ProbeResult

__all__ = [
    "DEFAULT_EAP_IDENTITY",
    "DEFAULT_FRAGMENT_SIZE",
    "EAP_DRAFT_LABEL",
    "MAX_RADIUS_ROUNDS",
    "MAX_TLS_BYTES",
    "EapTlsProbe",
    "RadiusAttrs",
    "RadiusPacket",
    "compliance_verdict",
    "decode_radius",
    "encode_radius",
    "message_authenticator",
    "response_authenticator",
]

#: EAP outer identity presented to the server. Realm-less so the server
#: does not proxy it; the ``.invalid`` TLD guarantees it matches no user.
DEFAULT_EAP_IDENTITY: Final[str] = "qwashed-probe@qwashed.invalid"
#: TLS bytes per EAP-TLS fragment on the way up. 1000 keeps every RADIUS
#: datagram well under the 4096-byte RFC 2865 ceiling.
DEFAULT_FRAGMENT_SIZE: Final[int] = 1000
#: Upper bound on RADIUS request/response rounds before giving up.
MAX_RADIUS_ROUNDS: Final[int] = 64
#: Upper bound on reassembled TLS bytes per direction.
MAX_TLS_BYTES: Final[int] = 64 * 1024
#: Label of the IETF document the compliance verdict is computed against.
EAP_DRAFT_LABEL: Final[str] = "draft-04"

# RADIUS (RFC 2865 / RFC 2869 / RFC 3579)
RAD_ACCESS_REQUEST: Final[int] = 1
RAD_ACCESS_ACCEPT: Final[int] = 2
RAD_ACCESS_REJECT: Final[int] = 3
RAD_ACCESS_CHALLENGE: Final[int] = 11
_RAD_CODE_NAMES: Final[dict[int, str]] = {
    1: "Access-Request",
    2: "Access-Accept",
    3: "Access-Reject",
    11: "Access-Challenge",
}
ATTR_USER_NAME: Final[int] = 1
ATTR_NAS_IP: Final[int] = 4
ATTR_NAS_PORT: Final[int] = 5
ATTR_SERVICE_TYPE: Final[int] = 6
ATTR_FRAMED_MTU: Final[int] = 12
ATTR_STATE: Final[int] = 24
ATTR_CALLED_STATION: Final[int] = 30
ATTR_CALLING_STATION: Final[int] = 31
ATTR_NAS_IDENTIFIER: Final[int] = 32
ATTR_NAS_PORT_TYPE: Final[int] = 61
ATTR_EAP_MESSAGE: Final[int] = 79
ATTR_MESSAGE_AUTHENTICATOR: Final[int] = 80

# EAP (RFC 3748) / EAP-TLS (RFC 5216, RFC 9190)
EAP_REQUEST: Final[int] = 1
EAP_RESPONSE: Final[int] = 2
EAP_SUCCESS: Final[int] = 3
EAP_FAILURE: Final[int] = 4
EAP_TYPE_IDENTITY: Final[int] = 1
EAP_TYPE_NAK: Final[int] = 3
EAP_TYPE_TLS: Final[int] = 13
TLS_FLAG_L: Final[int] = 0x80
TLS_FLAG_M: Final[int] = 0x40
TLS_FLAG_S: Final[int] = 0x20

#: ``_ssl.ENCODING_DER``; the ``ssl`` module does not re-export it, and the
#: 3.13+ ``get_unverified_chain()`` may hand back ``_ssl.Certificate`` objects.
_ENCODING_DER: Final[int] = 2

_HRR_RANDOM: Final[bytes] = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E23865C3F3"
)


class _RadiusError(Exception):
    """Internal: RADIUS-layer failure, mapped to a ProbeResult status."""

    def __init__(self, status: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


# ---------------------------------------------------------------------------
# RADIUS framing (shared by the probe and by test fakes)
# ---------------------------------------------------------------------------

RadiusAttrs = list[tuple[int, bytes]]


@dataclass
class RadiusPacket:
    code: int
    ident: int
    authenticator: bytes
    attrs: RadiusAttrs = field(default_factory=list)

    def get(self, attr_type: int) -> bytes | None:
        for t, v in self.attrs:
            if t == attr_type:
                return v
        return None

    def eap_message(self) -> bytes:
        return b"".join(v for t, v in self.attrs if t == ATTR_EAP_MESSAGE)


def _attr(t: int, v: bytes) -> bytes:
    if len(v) > 253:
        raise ValueError("RADIUS attribute value exceeds 253 bytes")
    return bytes([t, len(v) + 2]) + v


def encode_radius(
    code: int,
    ident: int,
    authenticator: bytes,
    attrs: RadiusAttrs,
    *,
    secret: bytes,
    request_authenticator: bytes | None = None,
) -> bytes:
    """Encode a RADIUS packet with a correct Message-Authenticator.

    For an Access-Request ``authenticator`` is the random Request
    Authenticator. For a response, pass the response authenticator
    placeholder (any 16 bytes) and the originating
    ``request_authenticator``; the Response Authenticator is computed
    here (RFC 2865 §3) and the Message-Authenticator uses the Request
    Authenticator in the header, as RFC 2869 §5.14 requires.
    """
    body = b"".join(_attr(t, v) for t, v in attrs if t != ATTR_MESSAGE_AUTHENTICATOR)
    ma_offset = 20 + len(body) + 2
    body += _attr(ATTR_MESSAGE_AUTHENTICATOR, b"\x00" * 16)
    length = 20 + len(body)
    hdr_auth = request_authenticator if request_authenticator is not None else authenticator
    pkt = bytearray(struct.pack("!BBH", code, ident, length) + hdr_auth + body)
    pkt[ma_offset : ma_offset + 16] = message_authenticator(bytes(pkt), secret)
    if request_authenticator is not None:
        pkt[4:20] = response_authenticator(bytes(pkt), request_authenticator, secret)
    return bytes(pkt)


def message_authenticator(packet_with_zeroed_ma: bytes, secret: bytes) -> bytes:
    """HMAC-MD5 Message-Authenticator (RFC 2869 §5.14). MD5 is mandated by the
    RADIUS protocol; it is a protocol constant here, not a security choice."""
    return hmac.new(secret, packet_with_zeroed_ma, hashlib.md5).digest()


def response_authenticator(packet: bytes, request_authenticator: bytes, secret: bytes) -> bytes:
    """Response Authenticator (RFC 2865 §3): MD5(Code+ID+Length+ReqAuth+Attrs+Secret)."""
    return hashlib.md5(  # noqa: S324 - protocol-mandated
        packet[:4] + request_authenticator + packet[20:] + secret
    ).digest()


def decode_radius(pkt: bytes) -> RadiusPacket:
    """Split a datagram into header + attribute list. Raises ``_RadiusError``
    (status ``malformed``) on framing violations. Does not authenticate."""
    if len(pkt) < 20:
        raise _RadiusError("malformed", "RADIUS datagram shorter than 20 bytes")
    code, ident, length = struct.unpack("!BBH", pkt[:4])
    if length < 20 or length > len(pkt):
        raise _RadiusError("malformed", "RADIUS length field inconsistent with datagram")
    attrs: RadiusAttrs = []
    i = 20
    while i < length:
        if i + 2 > length:
            raise _RadiusError("malformed", "truncated RADIUS attribute header")
        t, ln = pkt[i], pkt[i + 1]
        if ln < 2 or i + ln > length:
            raise _RadiusError("malformed", "RADIUS attribute length out of range")
        attrs.append((t, pkt[i + 2 : i + ln]))
        i += ln
    return RadiusPacket(code=code, ident=ident, authenticator=pkt[4:20], attrs=attrs)


def _verify_response(
    pkt: bytes, parsed: RadiusPacket, request_authenticator: bytes, secret: bytes
) -> None:
    """Check both authenticators on a response; raise ``refused`` on mismatch."""
    length = struct.unpack("!H", pkt[2:4])[0]
    pkt = pkt[:length]
    if not hmac.compare_digest(
        response_authenticator(pkt, request_authenticator, secret), parsed.authenticator
    ):
        raise _RadiusError(
            "refused", "RADIUS Response Authenticator mismatch (wrong shared secret?)"
        )
    ma_off = None
    i = 20
    while i + 2 <= length:
        t, ln = pkt[i], pkt[i + 1]
        if t == ATTR_MESSAGE_AUTHENTICATOR:
            ma_off = i + 2
            break
        i += ln
    if ma_off is None:
        raise _RadiusError(
            "malformed", "RADIUS response lacks Message-Authenticator (RFC 3579 §3.1)"
        )
    tmp = bytearray(pkt)
    tmp[4:20] = request_authenticator
    tmp[ma_off : ma_off + 16] = b"\x00" * 16
    if not hmac.compare_digest(
        message_authenticator(bytes(tmp), secret), pkt[ma_off : ma_off + 16]
    ):
        raise _RadiusError(
            "refused", "RADIUS Message-Authenticator mismatch (wrong shared secret?)"
        )


# ---------------------------------------------------------------------------
# EAP framing
# ---------------------------------------------------------------------------


def _eap(code: int, ident: int, body: bytes) -> bytes:
    return struct.pack("!BBH", code, ident, 4 + len(body)) + body


def _eap_tls_response(ident: int, flags: int, data: bytes, total_len: int | None = None) -> bytes:
    body = bytes([EAP_TYPE_TLS, flags])
    if flags & TLS_FLAG_L:
        body += struct.pack("!I", total_len if total_len is not None else len(data))
    return _eap(EAP_RESPONSE, ident, body + data)


@dataclass
class _EapRequest:
    code: int
    ident: int
    eap_type: int | None
    flags: int = 0
    tls_data: bytes = b""


def _parse_eap(b: bytes) -> _EapRequest:
    if len(b) < 4:
        raise _RadiusError("malformed", "EAP packet shorter than 4 bytes")
    code, ident, length = struct.unpack("!BBH", b[:4])
    if length < 4 or length > len(b):
        raise _RadiusError("malformed", "EAP length field inconsistent")
    body = b[4:length]
    req = _EapRequest(code=code, ident=ident, eap_type=None)
    if code in (EAP_REQUEST, EAP_RESPONSE) and body:
        req.eap_type = body[0]
        if req.eap_type == EAP_TYPE_TLS and len(body) >= 2:
            req.flags = body[1]
            rest = body[2:]
            if req.flags & TLS_FLAG_L:
                if len(rest) < 4:
                    raise _RadiusError("malformed", "EAP-TLS L flag without length field")
                rest = rest[4:]
            req.tls_data = rest
    return req


# ---------------------------------------------------------------------------
# Plaintext handshake observation
# ---------------------------------------------------------------------------


@dataclass
class _WireView:
    offered_groups: list[int] = field(default_factory=list)
    offered_key_shares: list[int] = field(default_factory=list)
    server_hello: _w.ServerHelloInfo | None = None
    saw_hrr: bool = False
    ske_group: int | None = None
    plaintext_cert: _w.CertificateInfo | None = None


def _iter_records(buf: bytes) -> Iterator[tuple[int, bytes]]:
    i = 0
    while i + 5 <= len(buf):
        ctype = buf[i]
        ln = struct.unpack("!H", buf[i + 3 : i + 5])[0]
        frag = buf[i + 5 : i + 5 + ln]
        if len(frag) < ln:
            return
        yield ctype, frag
        i += 5 + ln


def _parse_client_hello_groups(body: bytes) -> tuple[list[int], list[int]]:
    """Return (supported_groups, key_share groups) from our own ClientHello."""
    i = 2 + 32
    i += 1 + body[i]  # session id
    cs_len = struct.unpack("!H", body[i : i + 2])[0]
    i += 2 + cs_len
    i += 1 + body[i]  # compression
    groups: list[int] = []
    shares: list[int] = []
    if i + 2 > len(body):
        return groups, shares
    ext_len = struct.unpack("!H", body[i : i + 2])[0]
    i += 2
    end = min(i + ext_len, len(body))
    while i + 4 <= end:
        et, ln = struct.unpack("!HH", body[i : i + 4])
        ev = body[i + 4 : i + 4 + ln]
        if et == 10 and len(ev) >= 2:
            n = struct.unpack("!H", ev[:2])[0]
            groups = [
                struct.unpack("!H", ev[2 + k : 4 + k])[0]
                for k in range(0, n, 2)
                if 4 + k <= len(ev)
            ]
        elif et == 51 and len(ev) >= 2:
            n = struct.unpack("!H", ev[:2])[0]
            k = 2
            while k + 4 <= min(2 + n, len(ev)):
                g, kl = struct.unpack("!HH", ev[k : k + 4])
                shares.append(g)
                k += 4 + kl
        i += 4 + ln
    return groups, shares


def _scan(direction: str, buf: bytes, view: _WireView) -> None:
    reader = _w.HandshakeReader()
    for ctype, frag in _iter_records(buf):
        if ctype != _w.RECORD_HANDSHAKE:
            continue
        reader.feed(frag)
        for msg_type, msg_body, _raw in reader.messages():
            try:
                if direction == "client" and msg_type == _w.HS_CLIENT_HELLO:
                    view.offered_groups, view.offered_key_shares = _parse_client_hello_groups(
                        msg_body
                    )
                elif direction == "server" and msg_type == _w.HS_SERVER_HELLO:
                    info = _w.parse_server_hello(msg_body)
                    if info.is_hello_retry:
                        view.saw_hrr = True
                    else:
                        view.server_hello = info
                elif direction == "server" and msg_type == _w.HS_SERVER_KEY_EXCHANGE:
                    view.ske_group = _w.parse_server_key_exchange_named_curve(msg_body)
                elif direction == "server" and msg_type == _w.HS_CERTIFICATE:
                    view.plaintext_cert = _w.parse_certificate_message(msg_body, tls13=False)
            except (_w.TlsWireError, ValueError, IndexError, struct.error):
                # A message we could not parse is recorded as absent; the
                # library view and the fail-closed classifier cover the gap.
                continue


def compliance_verdict(*, version_str: str, group_name: str, offered_groups: list[int]) -> str:
    """Verdict against draft-ietf-emu-pqc-eap-tls-04 normative text:
    TLS 1.3 AND a PQ or PQ/T hybrid key-agreement group."""
    if not version_str or not group_name:
        return f"{EAP_DRAFT_LABEL}:unknown:no_negotiation_observed"
    if version_str != "TLSv1.3":
        return f"{EAP_DRAFT_LABEL}:fail:tls_version"
    gid = next((k for k, v in _w.GROUP_NAMES.items() if v == group_name), None)
    if gid is not None and gid in _w.PQ_KEX_GROUPS:
        return f"{EAP_DRAFT_LABEL}:pass"
    if not any(g in _w.PQ_KEX_GROUPS for g in offered_groups):
        return f"{EAP_DRAFT_LABEL}:unknown:probe_tls_stack_offered_no_pq_group"
    return f"{EAP_DRAFT_LABEL}:fail:classical_group"


# ---------------------------------------------------------------------------
# The probe
# ---------------------------------------------------------------------------


class EapTlsProbe(Probe):
    """Start EAP-TLS with a RADIUS server and record what it negotiates.

    Parameters
    ----------
    timeout_seconds:
        Per-round UDP receive timeout. Each round is retransmitted twice
        before the target is declared unreachable.
    fragment_size:
        TLS bytes per EAP-TLS fragment sent to the server.
    identity:
        EAP outer identity / ``User-Name``. Defaults to a ``.invalid`` name.
    """

    def __init__(
        self,
        *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        fragment_size: int = DEFAULT_FRAGMENT_SIZE,
        identity: str = DEFAULT_EAP_IDENTITY,
    ) -> None:
        self._timeout = float(timeout_seconds)
        self._frag = int(fragment_size)
        self._identity = identity

    # -- public ---------------------------------------------------------

    def probe(self, target: AuditTarget) -> ProbeResult:
        start = time.monotonic()
        if target.protocol != "eap":
            return ProbeResult(
                target=target,
                status="malformed",
                error_detail=f"EapTlsProbe received protocol={target.protocol!r}",
            )
        secret_env = target.secret_env or ""
        secret_val = os.environ.get(secret_env)
        if not secret_val:
            return ProbeResult(
                target=target,
                status="malformed",
                error_detail=(
                    f"RADIUS shared secret not found in environment variable {secret_env!r}"
                ),
            )
        try:
            return self._run(target, secret_val.encode(), start)
        except _RadiusError as exc:
            return ProbeResult(
                target=target,
                status=exc.status,  # type: ignore[arg-type]
                error_detail=exc.detail,
                elapsed_seconds=time.monotonic() - start,
            )
        except ssl.SSLError as exc:
            # Checked before OSError: ssl.SSLError is an OSError subclass.
            return ProbeResult(
                target=target,
                status="malformed",
                error_detail=f"{type(exc).__name__} during EAP-TLS handshake",
                elapsed_seconds=time.monotonic() - start,
            )
        except OSError as exc:
            return ProbeResult(
                target=target,
                status="unreachable",
                error_detail=f"{type(exc).__name__} during EAP-TLS probe",
                elapsed_seconds=time.monotonic() - start,
            )

    # -- internals ------------------------------------------------------

    def _run(self, target: AuditTarget, secret: bytes, start: float) -> ProbeResult:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # posture probe: observe, do not trust
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = ctx.wrap_bio(incoming, outgoing, server_side=False)

        view = _WireView()
        extras: dict[str, str] = {}
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self._timeout)
        rad_id = secrets.randbelow(256)
        state: bytes | None = None
        rounds = 0
        pending = bytearray()
        pending_total = 0
        rx = bytearray()
        tls_in = 0
        tls_out = 0
        handshake_done = False
        first_method: int | None = None
        nak_sent = False
        leaf_der: bytes | None = None
        lib_version = ""
        lib_cipher = ""

        def exchange(eap_payload: bytes) -> RadiusPacket:
            nonlocal rad_id, state, rounds
            rounds += 1
            if rounds > MAX_RADIUS_ROUNDS:
                raise _RadiusError("malformed", f"exceeded {MAX_RADIUS_ROUNDS} RADIUS rounds")
            rad_id = (rad_id + 1) % 256
            req_auth = secrets.token_bytes(16)
            attrs: RadiusAttrs = [
                (ATTR_USER_NAME, self._identity.encode()),
                (ATTR_NAS_IDENTIFIER, b"qwashed-eap-probe"),
                (ATTR_NAS_IP, socket.inet_aton("127.0.0.1")),
                (ATTR_NAS_PORT, struct.pack("!I", 0)),
                (ATTR_NAS_PORT_TYPE, struct.pack("!I", 19)),  # Wireless-802.11
                (ATTR_SERVICE_TYPE, struct.pack("!I", 2)),  # Framed
                (ATTR_FRAMED_MTU, struct.pack("!I", self._frag + 100)),
                (ATTR_CALLED_STATION, b"02-00-00-00-00-00:qwashed"),
                (ATTR_CALLING_STATION, b"02-00-00-00-00-01"),
            ]
            attrs += [
                (ATTR_EAP_MESSAGE, eap_payload[i : i + 253])
                for i in range(0, len(eap_payload), 253)
            ]
            if state:
                attrs.append((ATTR_STATE, state))
            pkt = encode_radius(RAD_ACCESS_REQUEST, rad_id, req_auth, attrs, secret=secret)
            data = b""
            for _attempt in range(3):
                sock.sendto(pkt, (target.host, target.port))
                try:
                    data, _ = sock.recvfrom(8192)
                    break
                except TimeoutError:
                    continue
            if not data:
                raise _RadiusError(
                    "unreachable",
                    "no RADIUS response after 3 attempts (host down, UDP filtered, "
                    "or this NAS address is not in the server's client list)",
                )
            parsed = decode_radius(data)
            if parsed.ident != rad_id:
                raise _RadiusError("malformed", "RADIUS response identifier mismatch")
            _verify_response(data, parsed, req_auth, secret)
            st = parsed.get(ATTR_STATE)
            if st is not None:
                state = st
            return parsed

        def pump() -> None:
            nonlocal handshake_done, pending_total, tls_out, leaf_der, lib_version, lib_cipher
            if not handshake_done:
                try:
                    tls.do_handshake()
                    handshake_done = True
                    lib_version = tls.version() or ""
                    ci = tls.cipher()
                    lib_cipher = ci[0] if ci else ""
                    leaf_der = _leaf_der(tls)
                except ssl.SSLWantReadError:
                    pass
            else:
                with contextlib.suppress(ssl.SSLWantReadError):
                    tls.read(4096)  # drain tickets / RFC 9190 commitment byte
            out = outgoing.read()
            if out:
                tls_out += len(out)
                if tls_out > MAX_TLS_BYTES:
                    raise _RadiusError("malformed", "TLS output exceeded byte budget")
                _scan("client", out, view)
                pending.extend(out)
                pending_total = len(pending)

        def send_next(eap_id: int) -> RadiusPacket:
            nonlocal pending_total
            if not pending:
                return exchange(_eap_tls_response(eap_id, 0, b""))  # ACK
            first = len(pending) == pending_total
            chunk = bytes(pending[: self._frag])
            del pending[: self._frag]
            flags = TLS_FLAG_M if pending else 0
            if first and flags & TLS_FLAG_M:
                return exchange(_eap_tls_response(eap_id, flags | TLS_FLAG_L, chunk, pending_total))
            return exchange(_eap_tls_response(eap_id, flags, chunk))

        outcome = "incomplete"
        try:
            resp = exchange(
                _eap(EAP_RESPONSE, 1, bytes([EAP_TYPE_IDENTITY]) + self._identity.encode())
            )
            while True:
                if resp.code == RAD_ACCESS_ACCEPT:
                    outcome = "access-accept"
                    break
                if resp.code == RAD_ACCESS_REJECT:
                    outcome = "access-reject"
                    break
                if resp.code != RAD_ACCESS_CHALLENGE:
                    raise _RadiusError("malformed", f"unexpected RADIUS code {resp.code}")
                eap = _parse_eap(resp.eap_message())
                if eap.code != EAP_REQUEST:
                    raise _RadiusError(
                        "malformed", f"unexpected EAP code {eap.code} in Access-Challenge"
                    )
                if eap.eap_type != EAP_TYPE_TLS:
                    if first_method is None and eap.eap_type is not None:
                        first_method = eap.eap_type
                    if eap.eap_type == EAP_TYPE_IDENTITY:
                        resp = exchange(
                            _eap(
                                EAP_RESPONSE,
                                eap.ident,
                                bytes([EAP_TYPE_IDENTITY]) + self._identity.encode(),
                            )
                        )
                    else:
                        nak_sent = True
                        resp = exchange(
                            _eap(EAP_RESPONSE, eap.ident, bytes([EAP_TYPE_NAK, EAP_TYPE_TLS]))
                        )
                    continue
                if first_method is None:
                    first_method = EAP_TYPE_TLS
                if eap.flags & TLS_FLAG_S:
                    pump()
                    resp = send_next(eap.ident)
                    continue
                if not eap.tls_data and not (eap.flags & TLS_FLAG_M):
                    resp = send_next(eap.ident)  # server ACKed our fragment
                    continue
                rx.extend(eap.tls_data)
                tls_in += len(eap.tls_data)
                if tls_in > MAX_TLS_BYTES:
                    raise _RadiusError("malformed", "TLS input exceeded byte budget")
                if eap.flags & TLS_FLAG_M:
                    resp = exchange(_eap_tls_response(eap.ident, 0, b""))  # ask for more
                    continue
                chunk = bytes(rx)
                rx.clear()
                _scan("server", chunk, view)
                incoming.write(chunk)
                try:
                    pump()
                except ssl.SSLError as exc:
                    extras["tls_error"] = type(exc).__name__
                    out = outgoing.read()
                    if out:
                        pending.extend(out)
                        pending_total = len(pending)
                        try:
                            resp = send_next(eap.ident)
                            outcome = _RAD_CODE_NAMES.get(resp.code, str(resp.code)).lower()
                        except _RadiusError:
                            outcome = "tls-error"
                    else:
                        outcome = "tls-error"
                    break
                resp = send_next(eap.ident)
        finally:
            sock.close()

        return self._result(
            target,
            start,
            view,
            outcome,
            extras,
            rounds,
            handshake_done,
            first_method,
            nak_sent,
            leaf_der,
            lib_version,
            lib_cipher,
        )

    def _result(
        self,
        target: AuditTarget,
        start: float,
        view: _WireView,
        outcome: str,
        extras: dict[str, str],
        rounds: int,
        handshake_done: bool,
        first_method: int | None,
        nak_sent: bool,
        leaf_der: bytes | None,
        lib_version: str,
        lib_cipher: str,
    ) -> ProbeResult:
        elapsed = time.monotonic() - start
        extras["eap_outcome"] = outcome
        extras["radius_rounds"] = str(rounds)
        extras["eap_first_method_offered"] = str(first_method) if first_method is not None else ""
        extras["eap_nak_sent"] = "true" if nak_sent else "false"
        extras["handshake_completed"] = "true" if handshake_done else "false"
        extras["hello_retry_request"] = "true" if view.saw_hrr else "false"
        extras["client_offered_groups"] = ",".join(
            _w.GROUP_NAMES.get(g, f"group_0x{g:04x}") for g in view.offered_groups
        )
        extras["client_offered_key_shares"] = ",".join(
            _w.GROUP_NAMES.get(g, f"group_0x{g:04x}") for g in view.offered_key_shares
        )

        sh = view.server_hello
        if sh is None:
            return ProbeResult(
                target=target,
                status="refused",
                error_detail=(
                    f"EAP ended ({outcome}) before a TLS ServerHello was observed "
                    "(identity rejected, EAP-TLS not offered, or server misconfigured)"
                ),
                extras=extras,
                elapsed_seconds=elapsed,
            )

        version_str = _w_version_name(sh.selected_version) or lib_version
        cipher_name = _w.CIPHER_NAMES.get(
            sh.cipher_suite, lib_cipher or f"cipher_0x{sh.cipher_suite:04x}"
        )
        if sh.selected_group is not None:
            group_name = _w.GROUP_NAMES.get(sh.selected_group, f"group_0x{sh.selected_group:04x}")
            extras["key_exchange_group_source"] = "tls13_server_hello_key_share"
        elif view.ske_group is not None:
            group_name = _w.GROUP_NAMES.get(view.ske_group, f"group_0x{view.ske_group:04x}")
            extras["key_exchange_group_source"] = "tls12_server_key_exchange"
        else:
            group_name = ""
            extras["key_exchange_group_source"] = "none"

        cert: _w.CertificateInfo | None = None
        if leaf_der is not None:
            try:
                cert = _w.certificate_info_from_der(leaf_der)
                extras["certificate_source"] = "tls_stack_after_handshake"
            except ValueError:
                cert = None
        if cert is None and view.plaintext_cert is not None:
            cert = view.plaintext_cert
            extras["certificate_source"] = "tls12_plaintext_certificate_message"

        extras["ietf_emu_pqc_eap_tls"] = compliance_verdict(
            version_str=version_str, group_name=group_name, offered_groups=view.offered_groups
        )
        return ProbeResult(
            target=target,
            status="ok",
            negotiated_protocol_version=version_str,
            cipher_suite=cipher_name,
            key_exchange_group=group_name,
            signature_algorithm=(
                _w.cert_sig_algo_friendly_name(cert.leaf_signature_algorithm_oid) if cert else ""
            ),
            public_key_bits=cert.public_key_bits if cert else None,
            public_key_algorithm_family=cert.public_key_algorithm_family if cert else None,
            cert_not_after=cert.not_after if cert else None,
            aead=_classify_tls_aead(version_str=version_str, cipher_name=cipher_name),
            extras=extras,
            elapsed_seconds=elapsed,
        )


def _leaf_der(tls: ssl.SSLObject) -> bytes | None:
    """Leaf certificate DER from the TLS stack, across Python versions."""
    chain_fn = getattr(tls, "get_unverified_chain", None)
    if chain_fn is not None:
        try:
            chain = chain_fn()
        except ssl.SSLError:
            chain = None
        if chain:
            first = chain[0]
            return first if isinstance(first, bytes) else first.public_bytes(_ENCODING_DER)
    return tls.getpeercert(binary_form=True)


def _w_version_name(version: int) -> str:
    return {0x0304: "TLSv1.3", 0x0303: "TLSv1.2", 0x0302: "TLSv1.1", 0x0301: "TLSv1.0"}.get(
        version, ""
    )
