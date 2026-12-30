# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mark Eatherly
"""Internal TLS wire-format helpers for :class:`qwashed.audit.probe.NativeTlsProbe`.

This module is *internal*. Public surface is ``NativeTlsProbe`` in
:mod:`qwashed.audit.probe`; this module is implementation detail and
may change without notice. It exists only so the wire-handling code is
readable in isolation, not braided into the probe class.

Scope
-----
* TLS 1.3 (RFC 8446) and TLS 1.2 (RFC 5246) ClientHello assembly.
* ServerHello parsing (extensions: ``supported_versions``, ``key_share``).
* Handshake-message reassembly across record boundaries.
* TLS 1.3 key schedule: HKDF-Extract / HKDF-Expand-Label / Derive-Secret.
* AES-128-GCM and AES-256-GCM record protection (server -> client only).
* Certificate handshake parsing (first cert DER -> signature algorithm OID).
* TLS 1.2 cleartext Certificate parsing.
* TLS 1.2 ServerKeyExchange parsing for the negotiated named curve.

Not in scope
------------
* PSK / session resumption.
* HelloRetryRequest handling (v0.2.0a2+). The first ClientHello carries only
  an X25519 key_share while advertising X25519MLKEM768 in supported_groups.
  Since late 2026 most large deployments PREFER the hybrid group and answer
  with an HRR demanding it (observed Dec 7 2026 on example.com,
  cloudflare.com, www.google.com). :func:`parse_server_hello` recognises
  the HRR key_share form (group only, RFC 8446 §4.2.8) and the cookie
  extension; :func:`build_client_hello` can then emit a second ClientHello
  carrying a real X25519MLKEM768 share (ML-KEM-768 via liboqs-python when
  installed) so the negotiated hybrid group is observed directly. Without
  liboqs the HRR itself is still reported as positive evidence of hybrid
  support instead of a parse failure.
* Client certificates, CertificateVerify, Finished, sending alerts.
* Application data.
* TLS 1.0 / 1.1 / SSLv3 — explicitly rejected.

Design notes
------------
* No private bytes from the wire are ever logged by callers; this module
  raises :class:`TlsWireError` with a stable status string and a
  short summary message, never with the raw wire bytes.
* Bounded: every read is gated by a caller-provided byte budget so a
  malicious server cannot make us allocate unboundedly. The budget is
  enforced in the caller, not here.
* All multi-byte integers are big-endian per TLS convention.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import secrets
import socket
import struct
from typing import Final

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

try:  # liboqs-python is the vault extra; the audit uses it opportunistically.
    import oqs as _oqs

    HAVE_MLKEM: bool = "ML-KEM-768" in _oqs.get_enabled_kem_mechanisms()
except Exception:
    _oqs = None
    HAVE_MLKEM = False

__all__ = [
    "CIPHER_NAMES",
    "GROUP_NAMES",
    "HAVE_MLKEM",
    "KEM_GROUP_SPECS",
    "PQ_KEX_GROUPS",
    "TLS13_CIPHER_PARAMS",
    "TLS_1_2",
    "TLS_1_3",
    "CertificateInfo",
    "ClientHelloMaterial",
    "HandshakeReader",
    "KemGroupSpec",
    "ServerHelloInfo",
    "TlsWireError",
    "build_client_hello",
    "cert_sig_algo_friendly_name",
    "certificate_info_from_der",
    "decrypt_tls13_record",
    "derive_tls13_server_handshake_keys",
    "ecdh_shared_secret",
    "hrr_transcript_prefix",
    "hybrid_shared_secret",
    "hybrid_shared_secret_x25519mlkem768",
    "kem_available",
    "parse_certificate_message",
    "parse_server_hello",
    "parse_server_key_exchange_named_curve",
    "read_record",
]


# ---------------------------------------------------------------------------
# Protocol constants
# ---------------------------------------------------------------------------

# Record content types (RFC 8446 §B.1)
RECORD_CHANGE_CIPHER_SPEC: Final[int] = 20
RECORD_ALERT: Final[int] = 21
RECORD_HANDSHAKE: Final[int] = 22
RECORD_APPLICATION_DATA: Final[int] = 23

# Handshake message types (RFC 8446 §B.3)
HS_CLIENT_HELLO: Final[int] = 1
HS_SERVER_HELLO: Final[int] = 2
HS_NEW_SESSION_TICKET: Final[int] = 4
HS_ENCRYPTED_EXTENSIONS: Final[int] = 8
HS_CERTIFICATE: Final[int] = 11
HS_SERVER_KEY_EXCHANGE: Final[int] = 12  # TLS 1.2
HS_CERTIFICATE_REQUEST: Final[int] = 13
HS_SERVER_HELLO_DONE: Final[int] = 14  # TLS 1.2
HS_CERTIFICATE_VERIFY: Final[int] = 15
HS_FINISHED: Final[int] = 20
HS_MESSAGE_HASH: Final[int] = 254  # synthetic transcript message after HRR (RFC 8446 §4.4.1)

# Extension types (IANA TLS-ExtensionType + RFC 8446 §B.3.1)
EXT_SERVER_NAME: Final[int] = 0
EXT_SUPPORTED_GROUPS: Final[int] = 10
EXT_SIGNATURE_ALGORITHMS: Final[int] = 13
EXT_PSK_KEY_EXCHANGE_MODES: Final[int] = 45
EXT_SUPPORTED_VERSIONS: Final[int] = 43
EXT_KEY_SHARE: Final[int] = 51
EXT_COOKIE: Final[int] = 44

# TLS protocol versions
TLS_1_3: Final[int] = 0x0304
TLS_1_2: Final[int] = 0x0303

# Named groups (RFC 8446 §4.2.7 + IANA + draft-kwiatkowski-tls-ecdhe-mlkem)
GROUP_X25519: Final[int] = 0x001D
GROUP_SECP256R1: Final[int] = 0x0017
GROUP_SECP384R1: Final[int] = 0x0018
GROUP_SECP521R1: Final[int] = 0x0019
GROUP_X25519MLKEM768: Final[int] = 0x11EC  # draft-ietf-tls-ecdhe-mlkem
GROUP_SECP256R1MLKEM768: Final[int] = 0x11EB
GROUP_SECP384R1MLKEM1024: Final[int] = 0x11ED
GROUP_MLKEM512: Final[int] = 0x0200  # draft-ietf-tls-mlkem (pure ML-KEM)
GROUP_MLKEM768: Final[int] = 0x0201
GROUP_MLKEM1024: Final[int] = 0x0202

GROUP_NAMES: Final[dict[int, str]] = {
    GROUP_X25519: "X25519",
    GROUP_SECP256R1: "secp256r1",
    GROUP_SECP384R1: "secp384r1",
    GROUP_SECP521R1: "secp521r1",
    # Named here so offered-group lists read cleanly; all classical in the tables.
    0x001E: "X448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0103: "ffdhe6144",
    0x0104: "ffdhe8192",
    GROUP_X25519MLKEM768: "X25519MLKEM768",
    GROUP_SECP256R1MLKEM768: "SecP256r1MLKEM768",
    GROUP_SECP384R1MLKEM1024: "SecP384r1MLKEM1024",
    GROUP_MLKEM512: "MLKEM512",
    GROUP_MLKEM768: "MLKEM768",
    GROUP_MLKEM1024: "MLKEM1024",
}

#: Groups whose selection by the server is positive evidence of PQ key exchange.
PQ_KEX_GROUPS: Final[frozenset[int]] = frozenset(
    {
        GROUP_X25519MLKEM768,
        GROUP_SECP256R1MLKEM768,
        GROUP_SECP384R1MLKEM1024,
        GROUP_MLKEM512,
        GROUP_MLKEM768,
        GROUP_MLKEM1024,
    }
)


@dataclasses.dataclass(frozen=True)
class KemGroupSpec:
    """Wire layout of a (hybrid) ML-KEM TLS group.

    Sources: draft-ietf-tls-ecdhe-mlkem-05 (May 2026) §3 and
    draft-ietf-tls-mlkem-11 (Sep 2026) §3. ``kem_first`` is True for
    X25519MLKEM768 (ML-KEM part first, then X25519) and False for the NIST
    curve hybrids (ECDH share first, then ML-KEM). Pure ML-KEM groups have
    no ECDH component. Shared-secret order follows the share order.
    """

    group: int
    name: str
    kem_alg: str  # liboqs mechanism name
    kem_pk_len: int
    kem_ct_len: int
    ecdh: str | None = None  # "x25519" | "p256" | "p384" | None
    ecdh_pub_len: int = 0
    ecdh_ss_len: int = 0
    kem_first: bool = True
    kem_ss_len: int = 32

    @property
    def client_share_len(self) -> int:
        return self.kem_pk_len + self.ecdh_pub_len

    @property
    def server_share_len(self) -> int:
        return self.kem_ct_len + self.ecdh_pub_len


KEM_GROUP_SPECS: Final[dict[int, KemGroupSpec]] = {
    GROUP_X25519MLKEM768: KemGroupSpec(
        GROUP_X25519MLKEM768,
        "X25519MLKEM768",
        "ML-KEM-768",
        1184,
        1088,
        ecdh="x25519",
        ecdh_pub_len=32,
        ecdh_ss_len=32,
        kem_first=True,
    ),
    GROUP_SECP256R1MLKEM768: KemGroupSpec(
        GROUP_SECP256R1MLKEM768,
        "SecP256r1MLKEM768",
        "ML-KEM-768",
        1184,
        1088,
        ecdh="p256",
        ecdh_pub_len=65,
        ecdh_ss_len=32,
        kem_first=False,
    ),
    GROUP_SECP384R1MLKEM1024: KemGroupSpec(
        GROUP_SECP384R1MLKEM1024,
        "SecP384r1MLKEM1024",
        "ML-KEM-1024",
        1568,
        1568,
        ecdh="p384",
        ecdh_pub_len=97,
        ecdh_ss_len=48,
        kem_first=False,
    ),
    GROUP_MLKEM512: KemGroupSpec(GROUP_MLKEM512, "MLKEM512", "ML-KEM-512", 800, 768),
    GROUP_MLKEM768: KemGroupSpec(GROUP_MLKEM768, "MLKEM768", "ML-KEM-768", 1184, 1088),
    GROUP_MLKEM1024: KemGroupSpec(GROUP_MLKEM1024, "MLKEM1024", "ML-KEM-1024", 1568, 1568),
}

# Kept for callers/tests that reference the X25519MLKEM768 sizes directly.
MLKEM768_PUBLIC_KEY_LEN: Final[int] = 1184
MLKEM768_CIPHERTEXT_LEN: Final[int] = 1088
X25519_KEY_LEN: Final[int] = 32


def kem_available(kem_alg: str) -> bool:
    """True when liboqs is loaded and enables ``kem_alg`` (e.g. "ML-KEM-768")."""
    if _oqs is None:
        return False
    try:
        return kem_alg in _oqs.get_enabled_kem_mechanisms()
    except Exception:
        return False


# Cipher suites
CIPHER_TLS13_AES_128_GCM_SHA256: Final[int] = 0x1301
CIPHER_TLS13_AES_256_GCM_SHA384: Final[int] = 0x1302

CIPHER_TLS12_ECDHE_RSA_AES128_GCM_SHA256: Final[int] = 0xC02F
CIPHER_TLS12_ECDHE_ECDSA_AES128_GCM_SHA256: Final[int] = 0xC02B
CIPHER_TLS12_ECDHE_RSA_AES256_GCM_SHA384: Final[int] = 0xC030
CIPHER_TLS12_ECDHE_ECDSA_AES256_GCM_SHA384: Final[int] = 0xC02C

CIPHER_NAMES: Final[dict[int, str]] = {
    CIPHER_TLS13_AES_128_GCM_SHA256: "TLS_AES_128_GCM_SHA256",
    CIPHER_TLS13_AES_256_GCM_SHA384: "TLS_AES_256_GCM_SHA384",
    CIPHER_TLS12_ECDHE_RSA_AES128_GCM_SHA256: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    CIPHER_TLS12_ECDHE_ECDSA_AES128_GCM_SHA256: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    CIPHER_TLS12_ECDHE_RSA_AES256_GCM_SHA384: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    CIPHER_TLS12_ECDHE_ECDSA_AES256_GCM_SHA384: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
}

#: TLS 1.3 cipher-suite parameters: hash class, hashlib name, key length (bytes).
#:
#: ``hashlib_name`` is stored explicitly because at class level
#: ``hashes.SHA256.name`` is a property descriptor, not a ``str`` — mypy
#: --strict complains, and runtime access on the class works only because
#: of an attribute alias inside the cryptography library. Pass the string
#: through the table to avoid the foot-gun.
TLS13_CIPHER_PARAMS: Final[dict[int, tuple[type[hashes.HashAlgorithm], str, int]]] = {
    CIPHER_TLS13_AES_128_GCM_SHA256: (hashes.SHA256, "sha256", 16),
    CIPHER_TLS13_AES_256_GCM_SHA384: (hashes.SHA384, "sha384", 32),
}

# Signature algorithms we offer in CH (RFC 8446 §4.2.3).
SIG_ALGOS_OFFERED: Final[list[int]] = [
    0x0807,  # ed25519
    0x0808,  # ed448
    0x0809,  # rsa_pss_pss_sha256
    0x080A,  # rsa_pss_pss_sha384
    0x0804,  # rsa_pss_rsae_sha256
    0x0805,  # rsa_pss_rsae_sha384
    0x0806,  # rsa_pss_rsae_sha512
    0x0403,  # ecdsa_secp256r1_sha256
    0x0503,  # ecdsa_secp384r1_sha384
    0x0603,  # ecdsa_secp521r1_sha512
    0x0401,  # rsa_pkcs1_sha256 (TLS 1.2 cert compat)
    0x0501,  # rsa_pkcs1_sha384
    0x0601,  # rsa_pkcs1_sha512
]

#: TLS 1.3 ServerHello random when message is HelloRetryRequest (RFC 8446 §4.1.3).
HRR_RANDOM: Final[bytes] = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

#: Hard cap on a single TLS record body. RFC 8446 says ciphertext records
#: must be <= 2^14 + 256; we accept that.
MAX_RECORD_BODY: Final[int] = 16384 + 256


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class TlsWireError(Exception):
    """Raised on malformed / unsupported TLS wire data.

    Carries a stable :attr:`status` string ("malformed", "refused",
    "tls_version_unsupported") so the caller can map the failure to a
    :class:`~qwashed.audit.schemas.ProbeStatus`.
    """

    def __init__(self, message: str, *, status: str = "malformed") -> None:
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------------------
# Wire encoding helpers
# ---------------------------------------------------------------------------


def _u8(x: int) -> bytes:
    return struct.pack(">B", x)


def _u16(x: int) -> bytes:
    return struct.pack(">H", x)


def _u24(x: int) -> bytes:
    return struct.pack(">I", x)[1:]


def _vec8(data: bytes) -> bytes:
    return _u8(len(data)) + data


def _vec16(data: bytes) -> bytes:
    return _u16(len(data)) + data


def _vec24(data: bytes) -> bytes:
    return _u24(len(data)) + data


# ---------------------------------------------------------------------------
# ClientHello assembly
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ClientHelloMaterial:
    """Materials retained after sending CH so we can finish the handshake.

    Attributes
    ----------
    record_bytes:
        Full TLS record (5-byte header + handshake message) ready to write
        to the socket.
    handshake_message:
        Just the handshake message (no record header) — used as the first
        chunk of the TLS 1.3 transcript hash.
    x25519_priv:
        Private key for the X25519 key_share offered in CH.
    """

    record_bytes: bytes
    handshake_message: bytes
    x25519_priv: X25519PrivateKey
    #: CH1 fields that a post-HRR CH2 MUST repeat (RFC 8446 §4.1.2).
    random_bytes: bytes = b""
    session_id: bytes = b""
    #: Group of the extra (PQ) key_share carried, if any.
    pq_group: int | None = None
    #: liboqs KeyEncapsulation holding the ML-KEM secret key for ``pq_group``.
    mlkem_kem: object | None = None
    #: EC private key (P-256 / P-384) for a NIST-curve hybrid share, if any.
    ecdh_priv: object | None = None


def build_client_hello(
    server_name: str,
    *,
    random_bytes: bytes | None = None,
    session_id: bytes | None = None,
    x25519_priv: X25519PrivateKey | None = None,
    pq_group: int | None = None,
    cookie: bytes | None = None,
    with_x25519_share: bool = True,
    pq_only: bool = False,
    extra_pq_groups: tuple[int, ...] = (),
    ec_group: int | None = None,
) -> ClientHelloMaterial:
    """Build a TLS 1.3 / 1.2 dual ClientHello.

    Three shapes, selected by the keyword arguments:

    * **browser-like first ClientHello** (``pq_group`` set, both shares):
      key_share = [``pq_group`` share, X25519 share]. This is what Chrome
      and Firefox send; a hybrid-capable server negotiates the hybrid
      group directly, a classical server picks X25519, and no
      HelloRetryRequest is needed in either case.
    * **post-HRR second ClientHello** (``pq_group`` set,
      ``with_x25519_share=False``): key_share = [``pq_group`` share] only,
      as RFC 8446 §4.2.8 requires. ``random_bytes``, ``session_id`` and
      ``x25519_priv`` MUST be the first ClientHello's.
    * **capability probe** (``pq_only=True``): supported_groups and
      key_share contain only ``pq_group``. A server that completes this
      handshake supports that group even if it prefers classical when
      offered both; a server that does not sends handshake_failure.

    ``pq_group=None`` gives the classical-only ClientHello (X25519 share,
    PQ groups still advertised) used when liboqs is unavailable.

    Parameters
    ----------
    server_name:
        Hostname for SNI. Must be an ASCII label (RFC 6066). IP literals
        cause Qwashed to omit SNI rather than send a non-conforming label.
    random_bytes, session_id, x25519_priv:
        Supplied when building the second ClientHello after a
        HelloRetryRequest; RFC 8446 §4.1.2 requires CH2 to repeat them.
        Fresh values are generated when omitted.
    pq_group:
        A group in :data:`KEM_GROUP_SPECS`; a key_share for it is built with
        liboqs (and ``cryptography`` for the NIST-curve hybrids). Raises
        :class:`TlsWireError` for unknown groups or when the KEM is not
        available.
    cookie:
        Cookie from an HRR, echoed verbatim (RFC 8446 §4.2.2).
    with_x25519_share:
        Include the plain X25519 key_share alongside ``pq_group``'s.
    pq_only:
        Advertise and share only PQ groups (capability probe): all of
        :data:`KEM_GROUP_SPECS` are advertised, ``pq_group`` first.
    extra_pq_groups:
        Additional PQ groups to carry throw-away key_shares for (their
        secrets are not retained; used by the capability probe so a server
        that prefers pure ML-KEM or a NIST hybrid can accept without an HRR).
    ec_group:
        ``GROUP_SECP256R1`` or ``GROUP_SECP384R1``: carry a classical ECDHE
        key_share for it (used to answer an HRR that demands a NIST curve).
        Mutually exclusive with ``pq_group``.
    """
    x25519_priv = x25519_priv or X25519PrivateKey.generate()
    x25519_pub_bytes = x25519_priv.public_key().public_bytes_raw()

    random_bytes = random_bytes if random_bytes is not None else secrets.token_bytes(32)
    # TLS 1.3 "compatibility mode": send a fresh 32-byte legacy_session_id
    # so middleboxes that remember TLS 1.2-shaped flows do not panic.
    session_id = session_id if session_id is not None else secrets.token_bytes(32)

    mlkem_kem: object | None = None
    ecdh_priv: object | None = None
    pq_share: bytes | None = None
    if pq_only and pq_group is None:
        raise TlsWireError("pq_only requires pq_group", status="malformed")
    if pq_group is not None:
        spec = KEM_GROUP_SPECS.get(pq_group)
        if spec is None:
            raise TlsWireError(
                f"cannot build key_share for group 0x{pq_group:04x}", status="malformed"
            )
        if not kem_available(spec.kem_alg):
            raise TlsWireError(
                f"{spec.name} key_share requires liboqs-python with {spec.kem_alg} "
                "(qwashed[audit-pq])",
                status="malformed",
            )
        kem = _oqs.KeyEncapsulation(spec.kem_alg)
        kem_pub = bytes(kem.generate_keypair())
        if len(kem_pub) != spec.kem_pk_len:  # pragma: no cover - library contract
            raise TlsWireError(
                f"{spec.kem_alg} public key has unexpected length", status="malformed"
            )
        mlkem_kem = kem
        if spec.ecdh is None:
            pq_share = kem_pub
        elif spec.ecdh == "x25519":
            pq_share = kem_pub + x25519_pub_bytes if spec.kem_first else x25519_pub_bytes + kem_pub
        else:
            curve = ec.SECP256R1() if spec.ecdh == "p256" else ec.SECP384R1()
            ec_priv = ec.generate_private_key(curve)
            ec_pub = ec_priv.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
            if len(ec_pub) != spec.ecdh_pub_len:  # pragma: no cover - library contract
                raise TlsWireError("EC public point has unexpected length", status="malformed")
            ecdh_priv = ec_priv
            pq_share = kem_pub + ec_pub if spec.kem_first else ec_pub + kem_pub

    ec_share: bytes | None = None
    if ec_group is not None:
        if pq_group is not None:
            raise TlsWireError("ec_group and pq_group are mutually exclusive", status="malformed")
        if ec_group not in (GROUP_SECP256R1, GROUP_SECP384R1):
            raise TlsWireError(
                f"cannot build an EC key_share for group 0x{ec_group:04x}", status="malformed"
            )
        curve = ec.SECP256R1() if ec_group == GROUP_SECP256R1 else ec.SECP384R1()
        ec_priv = ec.generate_private_key(curve)
        ecdh_priv = ec_priv
        ec_share = ec_priv.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )

    extra_shares: list[tuple[int, bytes]] = []
    for g in extra_pq_groups:
        if g == pq_group:
            continue
        xspec = KEM_GROUP_SPECS.get(g)
        if xspec is None or not kem_available(xspec.kem_alg):
            continue
        xkem = _oqs.KeyEncapsulation(xspec.kem_alg)
        xpub = bytes(xkem.generate_keypair())
        if xspec.ecdh is None:
            xshare = xpub
        elif xspec.ecdh == "x25519":
            xshare = xpub + x25519_pub_bytes if xspec.kem_first else x25519_pub_bytes + xpub
        else:
            xcurve = ec.SECP256R1() if xspec.ecdh == "p256" else ec.SECP384R1()
            xec = (
                ec.generate_private_key(xcurve)
                .public_key()
                .public_bytes(
                    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
                )
            )
            xshare = xpub + xec if xspec.kem_first else xec + xpub
        extra_shares.append((g, xshare))

    cipher_suites = b"".join(
        _u16(c)
        for c in (
            CIPHER_TLS13_AES_128_GCM_SHA256,
            CIPHER_TLS13_AES_256_GCM_SHA384,
            CIPHER_TLS12_ECDHE_RSA_AES128_GCM_SHA256,
            CIPHER_TLS12_ECDHE_ECDSA_AES128_GCM_SHA256,
            CIPHER_TLS12_ECDHE_RSA_AES256_GCM_SHA384,
            CIPHER_TLS12_ECDHE_ECDSA_AES256_GCM_SHA384,
        )
    )
    extensions: list[bytes] = []

    # SNI — only if the hostname is a valid DNS label (not an IP literal).
    if _is_valid_sni(server_name):
        sni_entry = _u8(0) + _vec16(server_name.encode("ascii"))
        extensions.append(_u16(EXT_SERVER_NAME) + _vec16(_vec16(sni_entry)))

    # supported_versions: TLS 1.3, TLS 1.2
    sv = _vec8(_u16(TLS_1_3) + _u16(TLS_1_2))
    extensions.append(_u16(EXT_SUPPORTED_VERSIONS) + _vec16(sv))

    # supported_groups. Capability probe: only the PQ group. Browser-like: the
    # shared PQ group first (client preference), then X25519, the other PQ
    # groups (so a server that prefers one of them can HRR to it), then the
    # classical NIST curves. Classical-only CH1 (no liboqs): X25519 first.
    if pq_only:
        assert pq_group is not None  # noqa: S101 — checked above
        groups: list[int] = [pq_group] + [g for g, _ in extra_shares]
        groups += [g for g in KEM_GROUP_SPECS if g not in groups]
    else:
        pq_rest = [g for g in KEM_GROUP_SPECS if g != pq_group]
        groups = ([pq_group] if pq_group is not None else []) + [GROUP_X25519] + pq_rest
        groups += [GROUP_SECP256R1, GROUP_SECP384R1]
    sg = _vec16(b"".join(_u16(g) for g in groups))
    extensions.append(_u16(EXT_SUPPORTED_GROUPS) + _vec16(sg))

    # signature_algorithms
    sa = _vec16(b"".join(_u16(a) for a in SIG_ALGOS_OFFERED))
    extensions.append(_u16(EXT_SIGNATURE_ALGORITHMS) + _vec16(sa))

    # key_share. After an HRR the list MUST contain only the demanded group
    # (RFC 8446 §4.2.8: "replace the original key_share extension with one
    # containing only a new KeyShareEntry for the group indicated in the
    # selected_group field"). OpenSSL enforces this with an illegal_parameter
    # alert; large CDNs were observed to tolerate an extra X25519 entry, which
    # is why the Dec 7 2026 live runs passed before the s_server test did.
    ks_entries = b""
    if pq_share is not None and pq_group is not None:
        ks_entries += _u16(pq_group) + _vec16(pq_share)
    if ec_share is not None and ec_group is not None:
        ks_entries += _u16(ec_group) + _vec16(ec_share)
    for g, xshare in extra_shares:
        ks_entries += _u16(g) + _vec16(xshare)
    if with_x25519_share and not pq_only:
        ks_entries += _u16(GROUP_X25519) + _vec16(x25519_pub_bytes)
    if not ks_entries:
        raise TlsWireError("ClientHello would carry no key_share", status="malformed")
    extensions.append(_u16(EXT_KEY_SHARE) + _vec16(_vec16(ks_entries)))

    # cookie: echoed from an HRR (RFC 8446 §4.2.2); never sent unsolicited.
    if cookie is not None:
        extensions.append(_u16(EXT_COOKIE) + _vec16(_vec16(cookie)))

    # psk_key_exchange_modes: psk_dhe_ke (TLS 1.3 strongly recommends sending)
    pkm = _vec8(_u8(1))
    extensions.append(_u16(EXT_PSK_KEY_EXCHANGE_MODES) + _vec16(pkm))

    extensions_bytes = b"".join(extensions)

    # legacy_compression_methods<1..2^8-1>: send "null" (value 0) only.
    ch_body = (
        _u16(TLS_1_2)  # legacy_version
        + random_bytes
        + _vec8(session_id)
        + _vec16(cipher_suites)
        + _vec8(b"\x00")
        + _vec16(extensions_bytes)
    )

    hs_msg = _u8(HS_CLIENT_HELLO) + _vec24(ch_body)
    record = _u8(RECORD_HANDSHAKE) + _u16(TLS_1_2) + _vec16(hs_msg)

    return ClientHelloMaterial(
        record_bytes=record,
        handshake_message=hs_msg,
        x25519_priv=x25519_priv,
        random_bytes=random_bytes,
        session_id=session_id,
        pq_group=pq_group,
        mlkem_kem=mlkem_kem,
        ecdh_priv=ecdh_priv,
    )


def _is_valid_sni(hostname: str) -> bool:
    """True if ``hostname`` is suitable for the TLS SNI extension.

    Rejects IPv4 / IPv6 literals (RFC 6066 §3) and non-ASCII labels.
    """
    if not hostname:
        return False
    try:
        hostname.encode("ascii")
    except UnicodeEncodeError:
        return False
    # IPv4 literal heuristic: all dot-separated parts numeric.
    parts = hostname.split(".")
    if all(p.isdigit() for p in parts) and 1 <= len(parts) <= 4:
        return False
    # IPv6 literal: contains colons.
    return ":" not in hostname


# ---------------------------------------------------------------------------
# Record / handshake reading
# ---------------------------------------------------------------------------


def _recv_exact(sock: socket.socket, n: int, budget: list[int]) -> bytes:
    """Read exactly ``n`` bytes from ``sock`` or raise.

    ``budget`` is a one-element list tracking the running total bytes read
    from the socket so the caller can enforce a global cap.
    """
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise TlsWireError("connection closed mid-record", status="malformed")
        buf.extend(chunk)
        budget[0] += len(chunk)
    return bytes(buf)


def read_record(
    sock: socket.socket, budget: list[int], *, max_total: int
) -> tuple[int, int, bytes]:
    """Read one TLS record from ``sock``.

    Returns ``(content_type, legacy_version, payload_bytes)``. Caller is
    responsible for translating an Alert record (content_type==21) into
    a :class:`TlsWireError` with ``status="refused"``.
    """
    header = _recv_exact(sock, 5, budget)
    content_type = header[0]
    version = struct.unpack(">H", header[1:3])[0]
    length = struct.unpack(">H", header[3:5])[0]
    if length > MAX_RECORD_BODY:
        raise TlsWireError(f"oversized record body {length}", status="malformed")
    if budget[0] + length > max_total:
        raise TlsWireError("server response exceeded byte budget", status="malformed")
    payload = _recv_exact(sock, length, budget)
    return content_type, version, payload


# ---------------------------------------------------------------------------
# ServerHello
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ServerHelloInfo:
    """Parsed ServerHello.

    ``selected_version`` is the genuine post-TLS-1.3 version (from the
    ``supported_versions`` extension); ``legacy_version`` is the on-wire
    ``ServerHello.legacy_version`` field, kept distinct for diagnostics.
    """

    legacy_version: int
    random_bytes: bytes
    cipher_suite: int
    selected_version: int
    selected_group: int | None
    server_pub_key: bytes | None
    is_hello_retry: bool
    #: HRR cookie to echo in the second ClientHello (RFC 8446 §4.2.2).
    cookie: bytes | None = None


def parse_server_hello(body: bytes) -> ServerHelloInfo:
    """Parse a ServerHello handshake-message *body* (no record/HS header).

    Raises :class:`TlsWireError` on truncation or framing violation.
    """
    if len(body) < 38:
        raise TlsWireError("ServerHello too short", status="malformed")
    cur = 0
    legacy_version = struct.unpack(">H", body[cur : cur + 2])[0]
    cur += 2
    random_bytes = body[cur : cur + 32]
    cur += 32
    sid_len = body[cur]
    cur += 1
    if cur + sid_len + 3 > len(body):
        raise TlsWireError("ServerHello session_id overflow", status="malformed")
    cur += sid_len
    cipher_suite = struct.unpack(">H", body[cur : cur + 2])[0]
    cur += 2
    cur += 1  # legacy_compression_method

    selected_version = legacy_version
    selected_group: int | None = None
    server_pub_key: bytes | None = None
    is_hello_retry = random_bytes == HRR_RANDOM
    cookie: bytes | None = None

    if cur >= len(body):
        # Pre-TLS-1.3 servers may omit the extensions field entirely.
        return ServerHelloInfo(
            legacy_version=legacy_version,
            random_bytes=random_bytes,
            cipher_suite=cipher_suite,
            selected_version=selected_version,
            selected_group=None,
            server_pub_key=None,
            is_hello_retry=is_hello_retry,
        )

    ext_total = struct.unpack(">H", body[cur : cur + 2])[0]
    cur += 2
    if cur + ext_total > len(body):
        raise TlsWireError("ServerHello extensions overflow", status="malformed")
    end = cur + ext_total

    while cur < end:
        if cur + 4 > end:
            raise TlsWireError("ServerHello ext header overflow", status="malformed")
        ext_type = struct.unpack(">H", body[cur : cur + 2])[0]
        cur += 2
        ext_len = struct.unpack(">H", body[cur : cur + 2])[0]
        cur += 2
        if cur + ext_len > end:
            raise TlsWireError("ServerHello ext body overflow", status="malformed")
        ext_data = body[cur : cur + ext_len]
        cur += ext_len

        if ext_type == EXT_SUPPORTED_VERSIONS:
            if len(ext_data) != 2:
                raise TlsWireError("supported_versions wrong length", status="malformed")
            selected_version = struct.unpack(">H", ext_data)[0]
        elif ext_type == EXT_KEY_SHARE:
            if is_hello_retry:
                # HelloRetryRequest form: KeyShareHelloRetryRequest carries
                # only the NamedGroup the server wants (RFC 8446 §4.2.8).
                if len(ext_data) != 2:
                    raise TlsWireError("HRR key_share must be exactly 2 bytes", status="malformed")
                selected_group = struct.unpack(">H", ext_data)[0]
                continue
            if len(ext_data) < 4:
                raise TlsWireError("key_share too short", status="malformed")
            selected_group = struct.unpack(">H", ext_data[:2])[0]
            kl = struct.unpack(">H", ext_data[2:4])[0]
            if 4 + kl > len(ext_data):
                raise TlsWireError("key_share entry overflow", status="malformed")
            server_pub_key = ext_data[4 : 4 + kl]
        elif ext_type == EXT_COOKIE:
            if len(ext_data) < 2:
                raise TlsWireError("cookie too short", status="malformed")
            cl = struct.unpack(">H", ext_data[:2])[0]
            if 2 + cl != len(ext_data):
                raise TlsWireError("cookie length mismatch", status="malformed")
            cookie = ext_data[2 : 2 + cl]

    return ServerHelloInfo(
        legacy_version=legacy_version,
        random_bytes=random_bytes,
        cipher_suite=cipher_suite,
        selected_version=selected_version,
        selected_group=selected_group,
        server_pub_key=server_pub_key,
        is_hello_retry=is_hello_retry,
        cookie=cookie,
    )


# ---------------------------------------------------------------------------
# Handshake message reassembly
# ---------------------------------------------------------------------------


class HandshakeReader:
    """Pulls handshake messages out of a stream of cleartext TLS records.

    A handshake message can be fragmented across records, and one record
    can carry multiple back-to-back handshake messages. This class hides
    both cases. Fed cleartext handshake-record payloads via :meth:`feed`,
    yields ``(msg_type, msg_body, raw_msg)`` tuples from :meth:`messages`
    where ``raw_msg`` is the full handshake message bytes including its
    1-byte type and 3-byte length prefix (useful for transcript hashing).
    """

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, data: bytes) -> None:
        self._buf.extend(data)

    def messages(self) -> list[tuple[int, bytes, bytes]]:
        out: list[tuple[int, bytes, bytes]] = []
        while True:
            if len(self._buf) < 4:
                return out
            msg_type = self._buf[0]
            length = int.from_bytes(self._buf[1:4], "big")
            if len(self._buf) < 4 + length:
                return out
            raw = bytes(self._buf[: 4 + length])
            body = bytes(self._buf[4 : 4 + length])
            del self._buf[: 4 + length]
            out.append((msg_type, body, raw))


# ---------------------------------------------------------------------------
# TLS 1.3 key schedule
# ---------------------------------------------------------------------------


def hybrid_shared_secret(material: ClientHelloMaterial, server_share: bytes) -> bytes:
    """Derive the TLS 1.3 shared secret for ``material.pq_group`` from the
    server's key_share, per :data:`KEM_GROUP_SPECS` (ML-KEM decapsulation,
    plus ECDH for the hybrid groups; concatenated in share order).
    """
    if material.pq_group is None or material.mlkem_kem is None:
        raise TlsWireError("no PQ key material in ClientHello", status="malformed")
    spec = KEM_GROUP_SPECS[material.pq_group]
    if len(server_share) != spec.server_share_len:
        raise TlsWireError(
            f"{spec.name} server share has length {len(server_share)}, "
            f"expected {spec.server_share_len}",
            status="malformed",
        )
    if spec.ecdh is None:
        ct, ecdh_pub = server_share, b""
    elif spec.kem_first:
        ct, ecdh_pub = server_share[: spec.kem_ct_len], server_share[spec.kem_ct_len :]
    else:
        ecdh_pub, ct = server_share[: spec.ecdh_pub_len], server_share[spec.ecdh_pub_len :]

    kem_ss = bytes(material.mlkem_kem.decap_secret(ct))  # type: ignore[attr-defined]
    if len(kem_ss) != spec.kem_ss_len:  # pragma: no cover - library contract
        raise TlsWireError("ML-KEM shared secret has unexpected length", status="malformed")

    if spec.ecdh is None:
        return kem_ss
    if spec.ecdh == "x25519":
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

        ecdh_ss = material.x25519_priv.exchange(X25519PublicKey.from_public_bytes(ecdh_pub))
    else:
        if material.ecdh_priv is None:
            raise TlsWireError("no EC key material for NIST hybrid share", status="malformed")
        curve = ec.SECP256R1() if spec.ecdh == "p256" else ec.SECP384R1()
        peer = ec.EllipticCurvePublicKey.from_encoded_point(curve, ecdh_pub)
        ecdh_ss = material.ecdh_priv.exchange(ec.ECDH(), peer)  # type: ignore[attr-defined]
    if len(ecdh_ss) != spec.ecdh_ss_len:  # pragma: no cover - library contract
        raise TlsWireError("ECDH shared secret has unexpected length", status="malformed")
    return kem_ss + ecdh_ss if spec.kem_first else ecdh_ss + kem_ss


def hybrid_shared_secret_x25519mlkem768(
    material: ClientHelloMaterial, server_share: bytes
) -> bytes:
    """X25519MLKEM768 shared secret (thin wrapper over :func:`hybrid_shared_secret`)."""
    if material.pq_group != GROUP_X25519MLKEM768 or material.mlkem_kem is None:
        raise TlsWireError("no X25519MLKEM768 key material in ClientHello", status="malformed")
    return hybrid_shared_secret(material, server_share)


def ecdh_shared_secret(material: ClientHelloMaterial, ec_group: int, server_pub: bytes) -> bytes:
    """Classical ECDHE shared secret for an HRR-demanded NIST curve share."""
    if material.ecdh_priv is None:
        raise TlsWireError("no EC key material in ClientHello", status="malformed")
    curve = ec.SECP256R1() if ec_group == GROUP_SECP256R1 else ec.SECP384R1()
    expected = 65 if ec_group == GROUP_SECP256R1 else 97
    if len(server_pub) != expected:
        raise TlsWireError(
            f"EC server share has length {len(server_pub)}, expected {expected}", status="malformed"
        )
    peer = ec.EllipticCurvePublicKey.from_encoded_point(curve, server_pub)
    return bytes(material.ecdh_priv.exchange(ec.ECDH(), peer))  # type: ignore[attr-defined]


def hrr_transcript_prefix(ch1_handshake_message: bytes, hash_name: str) -> bytes:
    """Synthetic ``message_hash`` message that replaces ClientHello1 in the
    transcript after a HelloRetryRequest (RFC 8446 §4.4.1).

    The transcript then continues HRR || ClientHello2 || ServerHello || ...
    """
    digest = hashlib.new(hash_name, ch1_handshake_message).digest()
    return _u8(HS_MESSAGE_HASH) + _vec24(digest)


def _hkdf_extract(salt: bytes, ikm: bytes, hash_name: str) -> bytes:
    """RFC 5869 HKDF-Extract."""
    digest_size = hashlib.new(hash_name).digest_size
    if not salt:
        salt = b"\x00" * digest_size
    return hmac.new(salt, ikm, hash_name).digest()


def _hkdf_expand_label(
    secret: bytes,
    label: bytes,
    context: bytes,
    length: int,
    hash_algo: type[hashes.HashAlgorithm],
) -> bytes:
    """RFC 8446 §7.1 HKDF-Expand-Label."""
    full_label = b"tls13 " + label
    hkdf_label = (
        struct.pack(">H", length)
        + bytes([len(full_label)])
        + full_label
        + bytes([len(context)])
        + context
    )
    expander = HKDFExpand(algorithm=hash_algo(), length=length, info=hkdf_label)
    return expander.derive(secret)


def derive_tls13_server_handshake_keys(
    *,
    shared_secret: bytes,
    transcript_hash_after_sh: bytes,
    cipher_suite: int,
) -> tuple[bytes, bytes]:
    """Derive the TLS 1.3 server-handshake AEAD key + static IV.

    Implements the prefix of the RFC 8446 §7.1 key schedule needed to
    decrypt the server's encrypted handshake records (EncryptedExtensions,
    Certificate, CertificateVerify, Finished). Returns
    ``(server_handshake_key, server_handshake_iv)``.
    """
    if cipher_suite not in TLS13_CIPHER_PARAMS:
        raise TlsWireError(
            f"unsupported TLS 1.3 cipher 0x{cipher_suite:04x}",
            status="malformed",
        )
    hash_algo, hash_name, key_len = TLS13_CIPHER_PARAMS[cipher_suite]
    digest_size = hashlib.new(hash_name).digest_size

    # Empty PSK -> early_secret = HKDF-Extract(salt=0, IKM=0)
    early_secret = _hkdf_extract(b"\x00" * digest_size, b"\x00" * digest_size, hash_name)
    empty_hash = hashlib.new(hash_name, b"").digest()
    derived = _hkdf_expand_label(early_secret, b"derived", empty_hash, digest_size, hash_algo)
    handshake_secret = _hkdf_extract(derived, shared_secret, hash_name)
    server_hs_traffic = _hkdf_expand_label(
        handshake_secret,
        b"s hs traffic",
        transcript_hash_after_sh,
        digest_size,
        hash_algo,
    )
    server_key = _hkdf_expand_label(server_hs_traffic, b"key", b"", key_len, hash_algo)
    server_iv = _hkdf_expand_label(server_hs_traffic, b"iv", b"", 12, hash_algo)
    return server_key, server_iv


# ---------------------------------------------------------------------------
# AES-GCM record decrypt for TLS 1.3 server -> client
# ---------------------------------------------------------------------------


def decrypt_tls13_record(
    payload: bytes,
    *,
    key: bytes,
    static_iv: bytes,
    seq: int,
) -> tuple[int, bytes]:
    """Decrypt one TLS 1.3 application-data record.

    Returns ``(inner_content_type, inner_plaintext)``. Strips the
    record-padding zero bytes per RFC 8446 §5.4.
    """
    if len(payload) < 17:
        # 1 byte minimum inner record + 16-byte AEAD tag
        raise TlsWireError("encrypted record too short", status="malformed")
    seq_bytes = struct.pack(">Q", seq)
    nonce_iv_xor = b"\x00" * 4 + seq_bytes
    nonce = bytes(a ^ b for a, b in zip(static_iv, nonce_iv_xor, strict=True))
    aad = (
        bytes([RECORD_APPLICATION_DATA])
        + struct.pack(">H", TLS_1_2)
        + struct.pack(">H", len(payload))
    )
    aesgcm = AESGCM(key)
    plaintext_with_type = aesgcm.decrypt(nonce, payload, aad)
    end = len(plaintext_with_type) - 1
    while end >= 0 and plaintext_with_type[end] == 0:
        end -= 1
    if end < 0:
        raise TlsWireError("inner record had no content_type", status="malformed")
    inner_type = plaintext_with_type[end]
    return inner_type, plaintext_with_type[:end]


# ---------------------------------------------------------------------------
# Certificate parsing
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CertificateInfo:
    """First (leaf) certificate from a Certificate handshake message.

    Attributes
    ----------
    leaf_der:
        Raw DER-encoded leaf certificate.
    leaf_signature_algorithm_oid:
        Dotted-decimal OID of the certificate signature algorithm.
    public_key_algorithm_family:
        ``"rsa"``, ``"ec"``, ``"dsa"``, ``"ed25519"``, ``"ed448"``,
        ``"x25519"``, ``"x448"``, or ``None`` if the public-key type is
        not recognised. Used by the v0.2 scorer (§3.5).
    public_key_bits:
        RSA modulus or EC curve bit length. ``None`` for fixed-size
        algorithms (Ed25519, Ed448, X25519, X448) and when the size
        could not be determined.
    not_after:
        Leaf cert NotAfter as ISO 8601 ``YYYY-MM-DD`` (UTC).
    """

    leaf_der: bytes
    leaf_signature_algorithm_oid: str  # dotted-decimal OID
    public_key_algorithm_family: str | None = None
    public_key_bits: int | None = None
    not_after: str | None = None


def _classify_x509_public_key(
    cert: x509.Certificate,
) -> tuple[str | None, int | None]:
    """Return ``(family, bits)`` for ``cert``'s subject public key.

    ``bits`` is the RSA modulus / DSA p length / EC curve bit size. For
    fixed-size algorithms (Ed25519/Ed448/X25519/X448) ``bits`` is
    ``None`` because the bit length is implied by the family.
    """
    # Imports are lazy so the cryptography submodule pulls in only what
    # we actually need on this code path; same pattern as probe_smime.
    from cryptography.hazmat.primitives.asymmetric import (
        dsa,
        ec,
        ed448,
        ed25519,
        rsa,
    )
    from cryptography.hazmat.primitives.asymmetric import (
        x448 as _x448,
    )
    from cryptography.hazmat.primitives.asymmetric import (
        x25519 as _x25519,
    )

    # Typed as ``object`` on purpose: cryptography's stubs declare a closed

    # union of key classes, so an exhaustive isinstance chain makes the

    # defensive fallback 'unreachable' under some stub versions and reachable

    # under others; ``object`` keeps mypy --strict stable across both.

    pub: object = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return "rsa", pub.key_size
    if isinstance(pub, dsa.DSAPublicKey):
        return "dsa", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "ec", pub.curve.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "ed25519", None
    if isinstance(pub, ed448.Ed448PublicKey):
        return "ed448", None
    if isinstance(pub, _x25519.X25519PublicKey):
        return "x25519", None
    if isinstance(pub, _x448.X448PublicKey):
        return "x448", None
    return None, None


def _cert_not_after_iso(cert: x509.Certificate) -> str | None:
    """Return ``cert.not_valid_after_utc`` as ``YYYY-MM-DD`` or ``None``.

    Uses the timezone-aware accessor introduced in cryptography>=42 and
    falls back to the legacy naive accessor for older versions.
    """
    try:
        not_after = cert.not_valid_after_utc  # cryptography >= 42
    except AttributeError:  # pragma: no cover - legacy cryptography
        not_after = cert.not_valid_after
    # cryptography always returns a datetime here; the Optional return type
    # is kept for callers that treat "no expiry" as None.
    return not_after.strftime("%Y-%m-%d")


def parse_certificate_message(hs_body: bytes, *, tls13: bool) -> CertificateInfo:
    """Parse a Certificate handshake-message body and return the leaf cert.

    For TLS 1.3 the body is prefixed with a 1-byte
    ``certificate_request_context`` (always empty when the server is
    presenting its cert). For TLS 1.2 there is no such prefix.
    """
    cur = 0
    if tls13:
        if cur >= len(hs_body):
            raise TlsWireError("Certificate truncated (request context)", status="malformed")
        ctx_len = hs_body[cur]
        cur += 1
        if cur + ctx_len > len(hs_body):
            raise TlsWireError("Certificate request_context overflow", status="malformed")
        cur += ctx_len
    if cur + 3 > len(hs_body):
        raise TlsWireError("Certificate truncated (list len)", status="malformed")
    cert_list_len = int.from_bytes(hs_body[cur : cur + 3], "big")
    cur += 3
    if cur + cert_list_len > len(hs_body):
        raise TlsWireError("Certificate list overflow", status="malformed")
    end = cur + cert_list_len
    if cur + 3 > end:
        raise TlsWireError("Certificate list empty", status="malformed")
    cert_len = int.from_bytes(hs_body[cur : cur + 3], "big")
    cur += 3
    if cur + cert_len > end:
        raise TlsWireError("Certificate first entry overflow", status="malformed")
    leaf_der = hs_body[cur : cur + cert_len]
    return certificate_info_from_der(leaf_der)


def certificate_info_from_der(leaf_der: bytes) -> CertificateInfo:
    """Describe a DER-encoded leaf certificate the same way
    :func:`parse_certificate_message` does.

    Shared by the TLS probe (which extracts the leaf from a Certificate
    handshake message) and the EAP-TLS probe (which obtains the leaf from
    the TLS stack after an EAP-encapsulated handshake). Raises
    ``ValueError`` from ``cryptography`` on undecodable input.
    """
    cert = x509.load_der_x509_certificate(leaf_der)
    oid_dotted = cert.signature_algorithm_oid.dotted_string
    family, bits = _classify_x509_public_key(cert)
    return CertificateInfo(
        leaf_der=leaf_der,
        leaf_signature_algorithm_oid=oid_dotted,
        public_key_algorithm_family=family,
        public_key_bits=bits,
        not_after=_cert_not_after_iso(cert),
    )


# Cert-signature OIDs we recognise (RFC 5758, RFC 8410, RFC 4055).
CERT_SIG_ALGO_NAMES: Final[dict[str, str]] = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassa-pss",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448",
    # ML-DSA OIDs (NIST FIPS 204; OIDs assigned in CSOR 2.16.840.1.101.3.4.3)
    "2.16.840.1.101.3.4.3.17": "id-ml-dsa-44",
    "2.16.840.1.101.3.4.3.18": "id-ml-dsa-65",
    "2.16.840.1.101.3.4.3.19": "id-ml-dsa-87",
}


def cert_sig_algo_friendly_name(oid_dotted: str) -> str:
    """Return a stable name for a certificate signature OID, or ``oid:<dotted>``."""
    return CERT_SIG_ALGO_NAMES.get(oid_dotted, f"oid:{oid_dotted}")


# ---------------------------------------------------------------------------
# TLS 1.2 ServerKeyExchange parsing (ECDHE only)
# ---------------------------------------------------------------------------


def parse_server_key_exchange_named_curve(ske_body: bytes) -> int | None:
    """For an ECDHE ServerKeyExchange, return the named-curve ID (or None).

    Non-ECDHE ServerKeyExchange (e.g. DHE) is ignored here — the audit
    pipeline classifies it via the cipher suite name. Caller treats
    ``None`` as "named curve unknown".
    """
    if len(ske_body) < 4:
        return None
    curve_type = ske_body[0]
    if curve_type != 3:  # 3 = named_curve (RFC 4492 §5.4)
        return None
    return int(struct.unpack(">H", ske_body[1:3])[0])
