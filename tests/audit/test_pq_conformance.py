# SPDX-License-Identifier: Apache-2.0
"""PQC key-exchange conformance matrix for the native TLS probe.

Mirrors the endpoint catalogue of the public ground-truth TLS lab
("A Ground-Truth Lab Dataset for Testing How TLS Scanners Report ML-KEM
Key Exchange", arXiv:2612.05462, github.com/securagenai/pqc-tls-benchmark-
dataset, replayed on the Subvurs K11 2026-12-07) using ``openssl s_server``
(OpenSSL >= 3.5) instead of the lab's nginx images. Each row is one of the
lab's endpoint shapes expressed as an OpenSSL group list; the expectations
are what a correct auditor must report for it.

Mapping to the lab's primary questions (recorded in the JSON artifact this
module writes, ``QWASHED_CONFORMANCE_OUT`` or ``./pq_conformance_result.json``):

  hybrid_supported      <- key_exchange_group == "X25519MLKEM768"
                           or extras["pq_capable_group"] == "X25519MLKEM768"
  pq_supported          <- any ML-KEM group negotiated or accepted by the
                           PQ-only capability probe
  browser_like_outcome  <- key_exchange_group ("hybrid" if PQ group else "classical")
  classical_forced_by_hrr <- the server HRR'd us to a classical group we did
                           not share (never, with a browser-like CH1)
  tls12_handshake_succeeds <- negotiated_protocol_version == "TLSv1.2" on the
                           TLS1.2-only endpoint

This is the CI gate the Dec 2026 archive review asked for: the lab's own
RT-01 "retry to hybrid" endpoint is the case that was silently failing
before 0.2.0a2. Skipped when no OpenSSL with X25519MLKEM768 is available
(set ``QWASHED_TEST_OPENSSL``); the CI job ``pq-conformance`` builds one.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

import pytest

from qwashed.audit import _tls_wire as w
from qwashed.audit.classifier import classify, load_algorithm_tables
from qwashed.audit.probe import NativeTlsProbe
from qwashed.audit.schemas import AuditTarget

from .test_native_hrr import _PQ_OPENSSL, needs_pq_openssl, openssl_server  # noqa: F401

PQ_NAMES = {spec.name for spec in w.KEM_GROUP_SPECS.values()}


@dataclass(frozen=True)
class Endpoint:
    lab_id: str
    groups: str  # OpenSSL -groups list; "/" separates preference tuples
    tls_version_flag: str | None  # "-tls1_2" for the TLS1.2-only endpoint
    expect_kex: str  # key_exchange_group Qwashed must report
    expect_category: str  # classifier category
    hybrid_supported: bool  # lab ground truth for hybrid_supported
    note: str


# Lab endpoint shapes (arXiv:2612.05462 §4, Table 1) as OpenSSL group lists.
# "A/B" = retry to A if the client shared only B; "A:B" = one preference tuple.
MATRIX: list[Endpoint] = [
    Endpoint(
        "KX-01", "X25519:prime256v1", None, "X25519", "classical", False, "classical baseline"
    ),
    Endpoint(
        "KX-02",
        "X25519MLKEM768:X25519:prime256v1",
        None,
        "X25519MLKEM768",
        "hybrid_pq",
        True,
        "hybrid capable, hybrid preferred",
    ),
    Endpoint(
        "KX-03",
        "X25519/X25519MLKEM768:prime256v1",
        None,
        "X25519",
        "classical",
        True,
        "classical tuple first: browser outcome classical, capability probe finds the hybrid",
    ),
    Endpoint(
        "KX-03a",
        "X25519:X25519MLKEM768:prime256v1",
        None,
        "X25519MLKEM768",
        "hybrid_pq",
        True,
        "reordered within one tuple: OpenSSL follows client preference -> hybrid",
    ),
    Endpoint("KX-04", "X25519MLKEM768", None, "X25519MLKEM768", "hybrid_pq", True, "hybrid only"),
    Endpoint(
        "KX-05",
        "MLKEM768:X25519:prime256v1",
        None,
        "X25519",
        "classical",
        False,
        "pure ML-KEM + classical in one tuple: browser-like CH1 prefers X25519 over MLKEM768; "
        "no X25519MLKEM768 support (hybrid_supported false) but pq_capable via MLKEM768",
    ),
    Endpoint(
        "RT-01",
        "X25519MLKEM768/X25519:prime256v1",
        None,
        "X25519MLKEM768",
        "hybrid_pq",
        True,
        "retry to hybrid — the 0.2.0a1 blind spot; browser-like CH1 avoids the retry",
    ),
    Endpoint(
        "RT-02",
        "prime256v1/X25519MLKEM768:X25519",
        None,
        "secp256r1",
        "classical",
        True,
        "retry to classical: server demands secp256r1, probe answers with an ECDHE share; "
        "capability probe then finds the hybrid",
    ),
    Endpoint("PV-01", "X25519:prime256v1", "-tls1_2", "", "classical", False, "TLS 1.2 only"),
]


def _lab_answers(ep: Endpoint, res) -> dict[str, object]:  # type: ignore[no-untyped-def]
    pq = res.key_exchange_group in PQ_NAMES
    cap_group = res.extras.get("pq_capable_group", "")
    return {
        "lab_endpoint": ep.lab_id,
        "status": res.status,
        "negotiated_protocol_version": res.negotiated_protocol_version,
        "key_exchange_group": res.key_exchange_group,
        # lab question: X25519MLKEM768 specifically
        "hybrid_supported": res.key_exchange_group == "X25519MLKEM768"
        or cap_group == "X25519MLKEM768",
        # broader: any ML-KEM group
        "pq_supported": pq or res.extras.get("pq_capable") == "true",
        "browser_like_outcome": "hybrid"
        if pq
        else ("classical" if res.status == "ok" else "unknown"),
        "classical_forced_by_hrr": res.extras.get("hrr") == "true"
        and res.key_exchange_group not in PQ_NAMES,
        "tls12_handshake_succeeds": res.negotiated_protocol_version == "TLSv1.2",
        "extras": dict(res.extras),
        "error_detail": res.error_detail,
    }


_RESULTS: list[dict[str, object]] = []


@needs_pq_openssl
@pytest.mark.parametrize("ep", MATRIX, ids=[e.lab_id for e in MATRIX])
def test_lab_endpoint_shape(openssl_server, ep: Endpoint) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    port = openssl_server(ep.groups, tls_version_flag=ep.tls_version_flag)
    res = NativeTlsProbe(timeout_seconds=5).probe(
        AuditTarget(host="127.0.0.1", port=port, protocol="tls")
    )
    answers = _lab_answers(ep, res)
    _RESULTS.append(answers)

    assert res.status == "ok", f"{ep.lab_id}: {res.error_detail}"
    if ep.tls_version_flag == "-tls1_2":
        assert res.negotiated_protocol_version == "TLSv1.2"
        assert answers["tls12_handshake_succeeds"] is True
    else:
        assert res.negotiated_protocol_version == "TLSv1.3"
        assert res.key_exchange_group == ep.expect_kex, ep.note
        assert answers["hybrid_supported"] is ep.hybrid_supported, ep.note
        if ep.lab_id == "RT-02":
            assert res.extras.get("hrr") == "true"
            assert res.extras.get("hrr_requested_group") == "secp256r1"
            assert answers["classical_forced_by_hrr"] is True
        if ep.lab_id == "KX-05":
            assert answers["pq_supported"] is True, "MLKEM768 must be found by the PQ-only probe"
            assert res.extras.get("pq_capable_group") == "MLKEM768"
    finding = classify(res, tables=load_algorithm_tables())
    assert finding.category == ep.expect_category, (ep.note, finding.rationale)
    assert res.signature_algorithm  # certificate read on every completed handshake


@needs_pq_openssl
def test_write_conformance_artifact() -> None:
    """Persist the lab-style answers for every endpoint (CI uploads this)."""
    out = Path(os.environ.get("QWASHED_CONFORMANCE_OUT", "pq_conformance_result.json"))
    out.write_text(
        json.dumps(
            {
                "openssl": _PQ_OPENSSL,
                "kem_available_ml_kem_768": w.kem_available("ML-KEM-768"),
                "endpoints": _RESULTS,
            },
            indent=1,
        )
    )
    assert out.exists()
