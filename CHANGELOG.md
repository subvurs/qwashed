# Changelog

All notable changes to Qwashed will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Stabilization line for the eventual v0.2.0 release. Tracks the remaining
v0.2 ROADMAP work items (§3.1 hybrid release signing, §3.3 WG/IPsec,
§3.7 GPG key, §3.8 benchmarks, §3.9 mesh profile).

## [0.2.0a4] — 2026-12-30 (unreleased; held with 0.2.0a2/a3 until the v0.2 line is complete)

Adds the first probe that looks at enterprise Wi-Fi authentication rather
than at web or mail endpoints.

### Added

- **RADIUS / EAP-TLS probe** (`qwashed.audit.probe_eap.EapTlsProbe`,
  ROADMAP §3.10). A target with `protocol: eap` names a RADIUS
  authentication server (host, UDP port, and `secret_env`, the environment
  variable holding the shared secret). The probe plays NAS-plus-supplicant,
  starts EAP-TLS **without any client certificate**, and records what the
  server negotiates before it rejects the unenrolled peer: TLS version,
  key-exchange group, cipher suite, and leaf certificate algorithms. The
  group is read from the plaintext handshake (TLS 1.3 `ServerHello
  key_share`, TLS 1.2 `ServerKeyExchange`), the chain from the TLS stack
  after the client-side handshake (1.3) or from the plaintext `Certificate`
  message (1.2). EAP NAK to type 13 is sent when the server offers PEAP,
  TTLS or MD5 first. Fragmentation in both directions.
- `extras.ietf_emu_pqc_eap_tls`: verdict against the normative text of
  draft-ietf-emu-pqc-eap-tls-04 (TLS 1.3 **and** a PQ or PQ/T hybrid
  group): `draft-04:pass`, `draft-04:fail:tls_version`,
  `draft-04:fail:classical_group`, or `draft-04:unknown:…` when the probe's
  own OpenSSL could not offer a PQ group (fail-closed: a classical result
  against a classical-only offer proves nothing). Also recorded:
  `client_offered_groups`, `client_offered_key_shares`, `eap_outcome`,
  `eap_first_method_offered`, `eap_nak_sent`, `handshake_completed`,
  `hello_retry_request`, `key_exchange_group_source`, `certificate_source`,
  `radius_rounds`.
- Classifier treats `eap` with the TLS algorithm tables (rationale labelled
  `EAP-TLS`); roadmap gains `(eap, *)` baselines that say what to change on
  the RADIUS server **and** on the supplicants (Windows 11 ships the hybrid
  groups disabled; FreeRADIUS 3.2.x ships `tls_max_version = "1.2"`).
- `AuditTarget.secret_env` (required for `eap`, rejected elsewhere). The
  secret value is never written to the config, report, or logs.
- `_tls_wire.certificate_info_from_der`, shared by the TLS and EAP probes.
- `examples/audit/campus_radius.yaml`.
- 24 tests (`tests/audit/test_probe_eap.py`): RADIUS framing and both
  authenticators with tamper detection; the verdict function; a recorded
  ServerHello from FreeRADIUS 3.2.8 / OpenSSL 3.5.5 that parses to
  X25519MLKEM768 over TLS 1.3; and a loopback fake RADIUS + EAP-TLS server
  exercising the TLS 1.3 and TLS 1.2 paths, identity rejection, failure
  before ServerHello, wrong shared secret, unreachable port, and the
  fail-closed configuration errors.

### Notes

- **Operator vantage, not over-the-air.** The probe needs the RADIUS shared
  secret (anyone who can register a NAS can run it) and never touches a
  Wi-Fi radio. The lab record behind it — FreeRADIUS 3.2.8 on OpenSSL 3.5.5,
  hybrid / P-256-pinned / TLS 1.2 server arms, `eapol_test` comparison
  (which reports no key-exchange group) — is in the Subvurs tree,
  `commercialization/opportunity_path_e_pq_wifi/`. No in-the-wild RADIUS
  server has been probed with this code yet; interoperability beyond
  FreeRADIUS is untested.
- Two readings matter for a readiness report: what the server *can*
  negotiate (this probe, with OpenSSL ≥ 3.5 offering X25519MLKEM768) and
  what deployed supplicants *get* (wpa_supplicant 2.11 negotiates TLS 1.2
  by default even against a hybrid-capable server). Reporting only the
  first overstates readiness; the roadmap text says so.
- Golden reports gained a `secret_env: null` field on every target
  (schema addition; no score or category changed).

## [0.2.0a3] — 2026-12-27 (unreleased; held with 0.2.0a2 until the v0.2 line is complete)

Completes the post-quantum key-exchange work begun in 0.2.0a2 and adds the
public-lab conformance gate.

### Changed

- **Browser-like first ClientHello.** When ML-KEM is available the native
  probe now shares X25519MLKEM768 *and* X25519 in the first ClientHello
  (what Chrome/Firefox send). A hybrid-capable server negotiates the
  hybrid directly, a classical server picks X25519, and no
  HelloRetryRequest is needed in either case. The HRR path remains for
  servers that demand another group and for core-only installs.
  `extras["client_hello"] = "browser-like"` marks the direct case.
- All six ML-KEM groups are advertised in `supported_groups`
  (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024)
  so a server that prefers any of them can retry to it.

### Added

- **Second ClientHello for every ML-KEM group** (`KEM_GROUP_SPECS`): share
  layouts per draft-ietf-tls-ecdhe-mlkem-05 §3 (ML-KEM first for
  X25519MLKEM768; ECDH point first for the NIST-curve hybrids) and
  draft-ietf-tls-mlkem-11 §3 (pure ML-KEM: encapsulation key / ciphertext
  only). `hybrid_shared_secret()` derives the TLS secret for any of them;
  `kem_available()` gates each on the liboqs mechanism. Verified against
  OpenSSL 3.6.2 `s_server -groups <G>/X25519` for all five non-X25519
  groups.
- **Second ClientHello for secp256r1 / secp384r1** (`ec_group=`): a server
  that retries to a classical NIST curve (lab RT-02) now completes instead
  of failing as `malformed`.
- **PQ capability probe.** After a classical TLS 1.3 negotiation the probe
  opens one more connection offering ONLY ML-KEM groups (shares for
  X25519MLKEM768, MLKEM768, SecP256r1MLKEM768; all six advertised) and
  records `extras["pq_capable"]` ("true"/"false"/"unknown") and
  `extras["pq_capable_group"]`. This answers the lab's `hybrid_supported`
  question for servers that *can* do PQ but prefer classical when offered
  both — a case the browser-like outcome alone under-reports. Does not
  change `status` or the category. `NativeTlsProbe(capability_probe=False)`
  disables it.
- **Conformance matrix** `tests/audit/test_pq_conformance.py`: the public
  lab's endpoint shapes (arXiv:2612.05462 — KX-01…05, KX-03a, RT-01, RT-02,
  PV-01) as OpenSSL `s_server` group lists, with the auditor's expected
  key-exchange group, category, and lab-question answers
  (`hybrid_supported`, `pq_supported`, `browser_like_outcome`,
  `classical_forced_by_hrr`, `tls12_handshake_succeeds`). Writes
  `pq_conformance_result.json`. All nine shapes pass locally on OpenSSL
  3.6.2 + liboqs 0.15.
- **CI job `pq-conformance`**: builds OpenSSL 3.6.2 from source (cached),
  installs liboqs, runs the matrix and the HRR suite, asserts all shapes
  executed, uploads the JSON. This is the gate the Dec 2026 archive review
  asked for.
- New extra `audit-pq` is now what the conformance job installs.

### OpenSSL group-list semantics learned the hard way (recorded for the matrix)

- `"A:B"` is one preference tuple: the server follows the CLIENT's order
  among groups the client shared. `"A/B"` makes A its own tuple: the
  server takes A if the client shared it, else sends an HRR for A. The
  lab's KX-03 ("classical tuple first") is `X25519/X25519MLKEM768:…`;
  `X25519:X25519MLKEM768` (KX-03a) negotiates the hybrid with a browser-like
  client.
- A post-HRR ClientHello MUST carry only the demanded group's key_share
  (RFC 8446 §4.2.8); OpenSSL enforces it, large CDNs do not.

### Known limitations

- Capability probe uses one extra connection per classical target; disable
  with `capability_probe=False` for rate-sensitive hosts.
- A server that retries to a group outside `KEM_GROUP_SPECS` and the two
  NIST curves (e.g. secp521r1, FFDHE) is still reported `malformed`, with
  the group named.

## [0.2.0a2] — 2026-12-07

Defect release: the TLS auditor had gone blind on the modern internet.
Found while preparing a PQC-discovery test range under the Qwashed
umbrella; recorded before fixing (rigor §1). Evidence, before and after:
`docs/findings_20261207_hrr_blindspot/`.

### Fixed

#### NativeTlsProbe misparsed HelloRetryRequest (`key_share too short`)

- **Symptom.** `qwashed audit run --probe native` returned
  `status="malformed", error_detail="key_share too short"` → category
  `unknown` for example.com, cloudflare.com and www.google.com alike.
  The stdlib and sslyze probes also returned `unknown`, so in December
  2026 every modern server scored `unknown`.
- **Cause.** The first ClientHello advertised `X25519MLKEM768` in
  `supported_groups` but shared only X25519, on the documented
  assumption that servers would accept X25519 without a retry. Servers
  now PREFER the hybrid group and answer with a HelloRetryRequest whose
  `key_share` is the bare 2-byte group (RFC 8446 §4.2.8);
  `parse_server_hello` required ≥4 bytes and raised before the HRR
  branch. No test exercised an HRR.
- **Fix.** `parse_server_hello` understands the HRR `key_share` form and
  the `cookie` extension. On an HRR demanding `X25519MLKEM768`,
  `NativeTlsProbe` sends a second ClientHello (same random, session_id
  and X25519 key; `key_share` containing ONLY the demanded group, as
  §4.2.8 requires — OpenSSL rejects anything else; cookie echoed),
  derives the hybrid secret (ML-KEM-768 ct || X25519, via liboqs), builds
  the post-HRR transcript (synthetic `message_hash`, §4.4.1) and reads
  the Certificate as before. `extras` records `hrr`,
  `hrr_requested_group`, `handshake_completed`. Without liboqs the HRR
  is reported as `status="ok"` with the demanded group and
  `handshake_completed="false"` — positive evidence, not a parse error.
  An HRR demanding a classical group the probe never shares stays
  `malformed`, now with the group named.
- Group table extended: `MLKEM512/768/1024` (0x0200–0x0202),
  `SecP256r1MLKEM768` (0x11EB), `SecP384r1MLKEM1024` (0x11ED);
  `PQ_KEX_GROUPS` exported.
- New extra `audit-pq` (= liboqs-python) and `full` now includes it.

#### Classifier did not know the certificate signature names the probe emits

- **Symptom.** Even with a completed hybrid handshake the category stayed
  `unknown`: `signature='ecdsa-with-SHA256' (unknown)` and `_combine`
  is fail-closed.
- **Cause.** `tls_signature_algorithms` held TLS *SignatureScheme* names
  (`ecdsa_secp256r1_sha256`, …) while `NativeTlsProbe` reports the leaf
  certificate's signature-OID friendly name (`ecdsa-with-SHA256`,
  `sha256WithRSAEncryption`, `rsassa-pss`, `id-ml-dsa-65`). The two
  vocabularies never met, so the default probe had never produced a
  non-`unknown` TLS 1.3 classification since it landed (2026-05-06).
- **Fix.** `algorithm_tables.json` v2 adds the OID friendly names
  (classical and ML-DSA). A test asserts every name in
  `CERT_SIG_ALGO_NAMES` classifies.

### Added

- `tests/audit/test_native_hrr.py` (16 tests): HRR parsing and cookie,
  second-ClientHello shape, hybrid-secret layout against a simulated
  server, post-HRR transcript prefix, probe fallback without liboqs
  (canned-HRR TCP server), and an end-to-end test against OpenSSL ≥ 3.5
  `s_server -groups X25519MLKEM768/X25519` (the "/" tuple separator is
  what makes OpenSSL retry to the hybrid group; skipped when no such
  binary is found; set `QWASHED_TEST_OPENSSL` to point at one).

### Verified

- Live, 2026-12-07, Mac (liboqs 0.15 / liboqs-python 0.14.1): the three
  targets above now report `status="ok"`, `key_exchange_group=
  "X25519MLKEM768"`, `handshake_completed="true"`, category `hybrid_pq`.
- Suite: 563 passed, 1 skipped on macOS / Python 3.13 (the pre-existing
  `test_version_matches_pyproject` passes once the package is imported
  from this checkout; it fails only when another installed copy shadows
  it).

### Next (not in this release)

- Run the audit against the public ground-truth TLS lab
  (arXiv:2612.05462; replayed on K11 2026-12-07) as a CI gate — its
  RT-01 endpoint is exactly the HRR case.
- Second ClientHello for `SecP256r1MLKEM768` / pure `MLKEM768`
  (currently reported as evidence only).

## [0.2.0a1] — 2026-05-06

First v0.2 alpha. Mid-cycle pre-release that bundles every v0.2 ROADMAP
item that has landed so far, so users can install + smoke-test the new
audit probes and scoring on TestPyPI before the full v0.2.0. Versioned
as a PEP 440 alpha (`0.2.0a1`); `pip install qwashed` continues to
return v0.1.0 until v0.2.0 ships, but `pip install --pre qwashed` (or
`qwashed==0.2.0a1`) gets this preview.

ROADMAP §3.6 (vault format v0.2 migration path) landed 2026-05-05;
ROADMAP §3.4 (hand-rolled `NativeTlsProbe`, sslyze becomes opt-in via
`[audit-deep]`) landed 2026-05-06; ROADMAP §3.2 (Email PGP / S/MIME
audit probe) landed 2026-05-06; ROADMAP §3.5 (richer HNDL scoring)
landed 2026-05-06. v0.2 readers continue to read v0.1 vault entries
through the v0.4 deprecation window per `THREAT_MODEL.md`
§"Versioning and forward compatibility".

### Added

#### Richer HNDL scoring (ROADMAP §3.5) — 2026-05-06

- `qwashed/audit/schemas.py`:
  - `ProbeResult` gains four optional v0.2 fields, all defaulting to
    `None` so v0.1 fixtures and probes that do not yet populate them
    serialize identically:
    `public_key_bits: int | None` (RSA / DSA modulus bit length, or
    EC curve key size in bits); `public_key_algorithm_family: str | None`
    (coarse `"rsa" | "dsa" | "ec" | "elgamal" | ""` family used by the
    boost router); `cert_not_after: str | None` (ISO 8601 `YYYY-MM-DD`
    leaf-cert NotAfter); `aead: bool | None` (TLS 1.3 ⇒ `True`; TLS
    1.2 ⇒ True for GCM / CHACHA20 / CCM, False for CBC; `None` if not
    determined).
  - `ThreatProfile` gains three optional v0.2 fields:
    `enable_v02_scoring: bool = True` (master switch — set False to
    pin a profile to v0.1-equivalent scoring during the deprecation
    window); `key_length_thresholds: dict[str, int] | None` (override
    the `rsa_minimum` / `rsa_strong` / `ecc_minimum` cutoffs);
    `cert_lifetime_horizon: str | None` (override the
    `2030-01-01` default horizon).
- `qwashed/audit/scoring.py`:
  - New v0.2 boost catalog with per-arm and total caps as `Final`
    constants: `V02_MAX_PER_CONTRIBUTION = 0.10`,
    `V02_MAX_TOTAL_BOOST = 0.20`, `V02_BOOST_RSA_LT_MIN = 0.10`
    (RSA / DSA below `rsa_minimum`, default 2048),
    `V02_BOOST_RSA_LT_STRONG = 0.05` (RSA / DSA in
    `[rsa_minimum, rsa_strong)`, default `[2048, 3072)`),
    `V02_BOOST_ECC_LT_MIN = 0.05` (EC below `ecc_minimum`, default
    224 bits), `V02_BOOST_CERT_LIFETIME = 0.05` (NotAfter past
    horizon), `V02_BOOST_NON_AEAD = 0.05` (`aead is False`).
  - New `_resolve_key_length_thresholds(profile)` and
    `_resolve_cert_horizon(profile)` helpers consult the profile's
    optional override fields and fall back to the
    `DEFAULT_RSA_MIN_BITS` / `DEFAULT_RSA_STRONG_BITS` /
    `DEFAULT_ECC_MIN_BITS` / `DEFAULT_CERT_LIFETIME_HORIZON` constants.
    `ConfigurationError` on negative or non-monotonic values.
  - New `_compute_v02_boosts(probe, profile) -> list[(name, value, why)]`
    encapsulates the four arms (key-length, ECC-minimum, cert-lifetime,
    non-AEAD) and emits a per-arm rationale string.
  - New `_clamp_total_boost(boosts) -> (total, boosts_with_clamp_marker)`:
    proportionally scales each arm down when `sum > V02_MAX_TOTAL_BOOST`
    and appends `[clamped]` to the rationale of every clamped arm so
    the operator can see the cap fired.
  - `score_finding(...)` refactored: baseline (= v0.1 closed form)
    plus `total_boost`, clamped to `[0, 1]`. Rationale is extended
    with `v0.2 boosts: <name>+0.xx (why), …` when boosts apply.
    `enable_v02_scoring=False` short-circuits to baseline-only.
  - New `explain_finding(finding, profile) -> str`: multi-line
    breakdown — `target=…`, `category=… (baseline=W*A=…)`,
    `boost <name>=… (why)` per arm, `total_boost=… (clamped|raw)`,
    `score=…`, `severity=…`. Pure function (no I/O); used by
    `qwashed audit run --explain` for operator visibility.
- `qwashed/audit/_tls_wire.py`:
  - `CertificateInfo` extended with `public_key_algorithm_family`
    (`"rsa" | "dsa" | "ec" | "ed25519" | "ed448" | "x25519" | "x448"
    | None`), `public_key_bits` (RSA / DSA modulus, EC curve key size,
    or `None` for the Edwards / X-curve fixed-size keys), and
    `not_after` (ISO `YYYY-MM-DD`).
  - New `_classify_x509_public_key(cert)` helper isinstance-dispatches
    over `cryptography`'s `RSAPublicKey` / `DSAPublicKey` /
    `EllipticCurvePublicKey` / `Ed25519PublicKey` / `Ed448PublicKey`
    / `X25519PublicKey` / `X448PublicKey`.
  - New `_cert_not_after_iso(cert)` helper reads
    `not_valid_after_utc` (`cryptography>=42`) with a documented
    legacy-`not_valid_after` fallback, formats as `"%Y-%m-%d"`.
  - `parse_certificate_message(...)` populates the three new fields on
    the leaf cert.
- `qwashed/audit/probe.py`:
  - New `_classify_tls_aead(*, version_str, cipher_name) -> bool | None`:
    TLS 1.3 always `True` (every TLS 1.3 cipher suite is AEAD by spec);
    TLS 1.2 → `True` when the suite name carries `GCM`, `CHACHA20`, or
    `CCM`, `False` for `CBC`, otherwise `None`.
  - `StdlibTlsProbe` success path threads `aead=_classify_tls_aead(...)`
    into the `ProbeResult` (cert metadata fields remain `None` because
    `ssl.SSLSocket.getpeercert(binary_form=True)` is not parsed by this
    probe — the deeper extraction lives in `NativeTlsProbe`).
  - `NativeTlsProbe` (TLS 1.3 success path): threads
    `public_key_bits`, `public_key_algorithm_family`, `cert_not_after`
    (from the leaf `CertificateInfo`) and `aead` into the success
    `ProbeResult`.
  - `NativeTlsProbe` (TLS 1.2 path): captures `leaf_pk_bits`,
    `leaf_pk_family`, `leaf_not_after` locals during the
    `HS_CERTIFICATE` parse and threads them into the
    `SERVER_HELLO_DONE` success `ProbeResult` alongside `aead`.
- `qwashed/audit/probe_smime.py`:
  - `SmimeCertInfo` gains `public_key_family: str = ""` and
    `not_after: str | None = None`.
  - `_classify_public_key(...)` now returns
    `(wire_name, bit_length, family)`; EC keys report `curve.key_size`
    as the bit length so the v0.2 ECC threshold arm can fire.
  - New `_smime_not_after_iso(cert)` helper (parallel to the
    `_tls_wire` version).
  - `parse_smime_certificate(...)` populates the new fields.
  - `SmimeProbe.probe(...)` threads `public_key_bits` (`None` if
    zero), `public_key_algorithm_family` (`None` if empty), and
    `cert_not_after` into the success `ProbeResult`. The S/MIME wire
    transport has no notion of an AEAD cipher per se; `aead` remains
    `None` for this probe.
- `qwashed/audit/probe_pgp.py`:
  - `PgpKeyInfo` gains `family: str = ""` populated for every
    classified arm: `"rsa"` (algos 1/2/3), `"dsa"` (17),
    `"elgamal"` (16), `"ec"` (18, 19, 22, 25, 26, 27, 28). Unknown
    algorithm IDs leave the field empty so the boost router treats
    them as fail-closed.
  - `PgpProbe.probe(...)` threads
    `public_key_bits=info.bit_length if info.bit_length else None`
    and `public_key_algorithm_family=info.family or None` into the
    success `ProbeResult`. PGP transport carries no AEAD-cipher
    metadata; `aead` remains `None`.
- `qwashed/audit/cli.py`:
  - New `--explain` flag on `qwashed audit run`. After the JSON
    report is written (and any HTML / PDF renders), prints
    `explain_finding(finding, profile)` for every finding to
    `stderr` so it does not contaminate the canonical JSON written
    to `stdout` when `--output` is omitted.
  - `from qwashed.audit.scoring import explain_finding` added to the
    module imports.
- `tests/audit/test_scoring.py` (+19 new tests across 3 classes):
  - `TestV02Scoring` (16): no-data baseline preserves v0.1; RSA-1024
    fires `+0.10`; RSA-2048 fires `+0.05`; RSA-3072 fires nothing;
    DSA shares the RSA arm; ECC-160 fires `+0.05`; ECC-256 fires
    nothing; cert lifetime past horizon fires `+0.05` (and inside
    horizon fires nothing); `aead=False` fires `+0.05`; `aead=True`
    fires nothing; full-stack (RSA-1024 + lifetime + non-AEAD) sums
    to exactly `+0.20` (the cap); per-arm sanity check
    `V02_BOOST_RSA_LT_MIN <= V02_MAX_PER_CONTRIBUTION`; final score
    capped at `1.0` (journalism-classical-with-all-boosts case);
    `key_length_thresholds` override (custom `rsa_minimum=4096` makes
    a 3072-bit key fire `LT_MIN`); `cert_lifetime_horizon` override
    (custom horizon `2026-01-01` makes a 2027 NotAfter fire);
    `enable_v02_scoring=False` returns the v0.1 baseline.
  - `TestV02PropertyEnvelope` (1, hypothesis): for any combination of
    category × RSA bits × ECC bits × NotAfter × `aead` × family, the
    observed boost sits in `[-residual, V02_MAX_TOTAL_BOOST]` (the
    lower edge dips negative only when baseline + boost > 1 was
    clamped down).
  - `TestExplainFinding` (2): baseline-only output carries `target=`,
    `category=`, `score=`, `severity=`; full-boost output names every
    arm in its breakdown.
- `tests/audit/test_golden.py`:
  - `_DEFAULT_TLS_FIELDS` and `_HYBRID_TLS_FIELDS` extended with
    `public_key_bits`, `public_key_algorithm_family`,
    `cert_not_after`, `aead` so the canned probes exercise the v0.2
    code paths. The chosen values represent a "well-configured but
    classical" deployment (RSA-2048 / NotAfter inside horizon / AEAD
    cipher) so the boost arms remain at zero — the wire-format diff
    against v0.1 is a strict superset.
  - `civic_default.json`, `healthcare_healthcare.json`,
    `journalism_journalism.json`, `legal_legal.json` regenerated:
    findings carry the four new probe fields; signatures regenerated
    (deterministic-mode all-zero seed; bit-stable across runs).
- `tests/audit/test_probe_smime.py`:
  - `test_ecdsa_p256` updated: now asserts `info.public_key_bits ==
    256` and `info.public_key_family == "ec"` (was `bits == 0` under
    v0.1 because the field was reserved for RSA / DSA modulus only).
    Documented in the test as the §3.5 widening of EC key reporting.

### Verified

- macOS Darwin arm64 / Python 3.13.2 with `[audit]` and `[vault]`
  extras: `pytest` 543 passing + 1 skipped (the pre-existing
  conditional sslyze-not-installed test). 245 of those passes are
  in `tests/audit/`. New §3.5 surface: 19 scoring tests, 1 hypothesis
  property test, 4 regenerated golden fixtures, 1 widened S/MIME
  cert-info test.
- v0.1 fixtures continue to round-trip: `tests/audit/test_scoring.py`
  v0.1 cases (`TestSeverityFor`, `TestScoreFinding`, `TestAggregateScore`,
  `TestAggregateSeverity`, `TestPropertyMonotonic`) are unchanged
  and all pass — boosts are purely additive when probe data is
  present and zero otherwise, preserving the v0.1 closed-form
  `score = category_weight × archival_likelihood`.
- Boost envelope: the property test sweeps the full boost-input
  combinatorial space (4 categories × { RSA bits, ECC bits } × 5
  NotAfter dates × {None, True, False} AEAD × 5 family values) and
  asserts the observed boost is bounded by `V02_MAX_TOTAL_BOOST`.

### Documentation

- `docs/ROADMAP.md`: §3.5 marked `LANDED 2026-05-06` with a status
  block summarizing the boost catalog, the per-arm + total caps, and
  the `enable_v02_scoring` opt-out for v0.1-pinned profiles.
  Sequencing list updated with §3.5 strikethrough.
- `docs/AUDIT_GUIDE.md`: new "Reading the score (v0.2)" section
  documenting the boost catalog, the `--explain` flag, the
  `key_length_thresholds` / `cert_lifetime_horizon` /
  `enable_v02_scoring` profile overrides, and the bounded-envelope
  guarantee.

#### Email PGP / S/MIME audit probe (ROADMAP §3.2) — 2026-05-06

- `qwashed/audit/probe_pgp.py` (NEW): hand-rolled OpenPGP public-key
  parser. Reads binary or ASCII-armored OpenPGP key blocks; walks
  RFC 4880 §4.2 packet headers (old- and new-format, all three length
  encodings) to find the primary public-key packet (tag 6); skips
  subkeys (tag 14) and user-IDs. Classifies the primary's algorithm
  ID (1=RSA / 17=DSA / 18=ECDH / 19=ECDSA / 22=EdDSA legacy /
  25=X25519 / 26=X448 / 27=Ed25519 / 28=Ed448) and decodes the
  algorithm-specific public-key body — RSA modulus bit length
  bucketed to standard sizes, ECDH/ECDSA curve OID looked up against
  the `_OID_TO_CURVE_NAME` table (NIST P-256/P-384/P-521,
  brainpoolP256/384/512, Curve25519, Curve448). Returns an
  `OpenPGPKeyInfo` dataclass; never raises on a malformed blob.
  Hard cap `MAX_PGP_BYTES = 1 MiB`. **No** `gpg`/`pgpy`/`sequoia`
  shell-out — preserves the no-network-no-subprocess invariant.
- `qwashed/audit/probe_smime.py` (NEW): S/MIME (X.509) leaf-certificate
  parser using `cryptography.x509` (already a Qwashed dep). Tries PEM
  then DER. Classifies SubjectPublicKeyInfo via isinstance dispatch
  against `RSAPublicKey` / `DSAPublicKey` / `EllipticCurvePublicKey`
  / `Ed25519PublicKey` / `Ed448PublicKey` / `X25519PublicKey` /
  `X448PublicKey`. Maps `signature_algorithm_oid.dotted_string` against
  `_SIG_OID_TO_NAME` (PKCS#1 v1.5, RSASSA-PSS, ECDSA-SHA-2, EdDSA,
  DSA-SHA-2). RSASSA-PSS hash refinement reads
  `cert.signature_hash_algorithm` to produce `rsa_pss_sha{256,384,512}`.
  Hard cap `MAX_SMIME_BYTES = 1 MiB`. Never raises on malformed input.
  Out of scope (per §3.2 scope decision): chain validity, expiry,
  revocation, OCSP, AIA chasing.
- `qwashed/audit/probe_base.py` (NEW, internal): extracted `Probe` ABC
  to break the circular import between TLS-handshake and file-only
  probes.
- `qwashed/audit/probe.py`:
  - New `MultiplexProbe(probes: dict[str, Probe])`: routes per-protocol
    based on `target.protocol`. Returns `status="malformed"` with a
    typed `error_detail` if no probe is registered for the protocol.
  - New `build_default_probe(*, tls_probe=None) -> MultiplexProbe`
    factory: assembles a multiplex with `NativeTlsProbe` (or supplied
    TLS probe) plus `PgpProbe` and `SmimeProbe` slots.
  - `__all__` extended: `MultiplexProbe`, `PgpProbe`, `SmimeProbe`,
    `build_default_probe`.
- `qwashed/audit/schemas.py`:
  - `ProtocolKind` literal extended with `"pgp"` and `"smime"`.
  - New `FILE_ONLY_PROTOCOLS = frozenset({"pgp", "smime"})` constant.
  - `AuditTarget` gains `key_path: str | None = None` field.
  - New `_validate_protocol_fields` model validator: file-only protocols
    require a non-empty `key_path`; non-file-only protocols reject
    `key_path` outright. Both directions are fail-closed.
- `qwashed/audit/algorithm_tables.json`: three new sections —
  `pgp_public_key_algorithms`, `smime_public_key_algorithms`,
  `smime_signature_algorithms` — covering RSA bucketed sizes,
  Curve25519/448 (ECDH + EdDSA), NIST + brainpool ECDSA curves,
  and the SHA-2 / SHA-1 (deprecated) RSA-PKCS#1 v1.5, RSA-PSS,
  ECDSA, EdDSA, and DSA signature OIDs. All v0.2-known PQ
  algorithm wire-names placeholdered as `pq_only` / `hybrid_pq`
  for forward compatibility with the in-flight RFC 9580 hybrid
  OpenPGP profile.
- `qwashed/audit/classifier.py`:
  - `AlgorithmTables` gains `_pgp_public_key`, `_smime_public_key`,
    `_smime_signature` indexes plus `classify_pgp_public_key`,
    `classify_smime_public_key`, `classify_smime_signature` methods.
  - `classify_algorithm(...)` dispatch extended: protocol `"pgp"` /
    field `"public_key"`, protocol `"smime"` / fields
    `"public_key"` and `"signature"`.
  - `classify(probe)` extended: PGP findings derive their category
    from the primary key algorithm (probe's `signature_algorithm`
    field, repurposed); S/MIME combines public-key category and
    signature-algorithm category through the existing `_combine`
    rule (any unknown ⇒ unknown; both classical ⇒ classical; one
    PQ leg ⇒ hybrid_pq; all PQ ⇒ pq_only).
- `qwashed/audit/roadmap.py`:
  - `_ROADMAP_BASELINE` gains 8 entries: 4 PGP categories
    (classical / hybrid_pq / pq_only / unknown) and 4 S/MIME
    categories. Recommendations reference RFC 9580 hybrid OpenPGP
    (Ed25519 + ML-DSA-65), CA roadmap awareness for hybrid
    certificates, and chain-anchor caveats.
  - `_ROADMAP_NON_OK["unreachable"]` updated: explicitly mentions
    `key_path` for file-only PGP / S/MIME targets.
  - `_ROADMAP_NON_OK["malformed"]` updated: covers truncated
    OpenPGP packets, ASCII-armor with corrupted base64, PKCS#12
    bundle confusion, and private-key files supplied where a
    public key is expected.
- `qwashed/audit/cli.py`:
  - New `_resolve_key_path(raw_path, config_dir)` helper: relative
    `key_path` resolves against the config YAML's directory so audit
    bundles can ship `keys/` next to `email_pgp.yaml`. Absolute paths
    and `~`-expanded paths bypass resolution. Existence is **not**
    required at config-load time (file-only probes return
    `status="unreachable"` if the file is missing).
  - `_load_targets()` resolves `key_path` against
    `config_path.parent.resolve()` before pydantic validation.
  - `_probe_for_args()` rewritten to **always** return a
    `MultiplexProbe` with `tls`/`pgp`/`smime` slots wired. The
    `--probe {native,stdlib,sslyze}` selector now controls only
    which TLS implementation occupies the `tls` slot.
  - Module docstring updated with file-only YAML target example
    showing `protocol: pgp` + `key_path:`.
- `examples/audit/email_pgp.yaml` (NEW), `examples/audit/email_smime.yaml`
  (NEW): runnable example configs demonstrating the file-only target
  shape (host = key-owner email, port = 0, `key_path` relative to
  the YAML's directory).
- `tests/audit/test_probe_pgp.py` (NEW, 23 tests): hand-rolled
  OpenPGP packet builders (`_new_format_packet`, `_v4_packet_header`,
  `_mpi`, `_oid_prefixed`, `_ascii_armor`) so the test suite
  exercises every algorithm path without depending on `gpg`/`pgpy`.
  Coverage: RSA-1024/2048/4096, DSA-2048, Ed25519 native (algo 27),
  EdDSA legacy curve25519 (algo 22 reported as `ed25519`),
  ECDSA P-256, ECDH curve25519, unknown algo 99, ASCII-armor
  round-trip, garbage / empty / truncated / oversize blobs,
  primary-after-subkey discovery, wrong-protocol rejection.
- `tests/audit/test_probe_smime.py` (NEW, 21 tests): in-memory
  X.509 fixtures generated via `cryptography` (RSA-2048/3072,
  ECDSA-P256/P384, Ed25519, DSA-2048, RSASSA-PSS SHA-256/384).
  Both PEM and DER paths exercised. Coverage: ok / unreachable /
  malformed / oversize / wrong-protocol / `key_path`-missing
  (verified at the schema layer).
- `tests/audit/test_classifier.py` (+8 tests): per-table
  classification (`classify_pgp_public_key`,
  `classify_smime_public_key`, `classify_smime_signature`) and
  end-to-end `classify(probe)` for PGP / S/MIME findings,
  including the asymmetric-leg cases.
- `tests/audit/test_roadmap.py` (+9 tests, +1 fixed): 4 PGP +
  4 S/MIME baseline coverage, file-target unreachable note,
  and the existing `"not a valid TLS or SSH"` assertion updated
  to the new `"not a valid TLS / SSH"` wording. Roadmap-table
  completeness assertion expanded to all 16 (proto, category)
  pairs.
- `tests/golden/*.json` regenerated for the updated non-OK
  status text in `roadmap.py`. Underlying findings are
  byte-identical; only the non-OK advisory wording changed.

### Verified

- macOS Darwin arm64 / Python 3.13.2 with `[audit]` and `[vault]`
  extras: `pytest` 523 passing + 1 skipped (the pre-existing
  conditional sslyze-not-installed test). 225 of those passes are
  in `tests/audit/`. New: 23 PGP probe tests, 21 SMIME probe tests,
  8 classifier extensions, 9 roadmap extensions.
- Public mirror (`/Users/mvm/Desktop/subvurs-public/qwashed/`) sync'd
  via `rsync --delete` and re-tested: 225/audit pass, parity with
  the source tree.
- File-only target path resolution smoke-tested via
  `_load_targets()` against both new example YAMLs:
  `examples/audit/email_pgp.yaml` and
  `examples/audit/email_smime.yaml` resolve relative `key_path`
  against the YAML directory as designed.
- Backward compatibility: pre-existing TLS / SSH probe codepaths
  unchanged. The v0.1 golden audit fixtures were regenerated only
  because the `roadmap.py` non-OK *advisory text* was extended to
  mention file targets — no logical / scoring / classification
  change. v0.1-shaped audit reports (TLS / SSH only) continue to
  produce byte-identical signed JSON modulo this advisory-text
  delta.

### Documentation

- `docs/ROADMAP.md`: §3.2 marked `LANDED 2026-05-06` with a
  status block summarizing deviations from the original scope
  (hand-rolled OpenPGP parser instead of `pgpy`; `MultiplexProbe`
  routing; relative `key_path` resolution; keyring/WKD/HKP
  discovery deferred to v0.3 as originally Risk-flagged).
  Sequencing list (§4) updated with §3.2 strikethrough.

#### Hand-rolled TLS probe / `NativeTlsProbe` (ROADMAP §3.4) — 2026-05-06

- `qwashed/audit/_tls_wire.py` (NEW, internal): self-contained TLS 1.2 /
  1.3 wire-format helpers built on `cryptography`'s primitives only —
  no `ssl`-module reliance, no third-party TLS library. Module surface:
  - Record / handshake framing constants (record / handshake / extension
    type codes per RFC 8446 + RFC 5246, fixed HelloRetryRequest
    `random` per §4.1.4, `TLS_1_2`/`TLS_1_3` legacy/protocol versions).
  - `build_client_hello(hostname, *, server_name=...)`: emits a
    deterministic ClientHello with `supported_versions` (TLS 1.2 + 1.3),
    `signature_algorithms` (ed25519, ML-DSA OIDs, ECDSA / RSA-PSS),
    `supported_groups` (X25519, X25519MLKEM768 codepoint
    `0x11EC` per draft-kwiatkowski-tls-ecdhe-mlkem, P-256, P-384), and a
    fresh X25519 `key_share`. Returns `(client_hello_bytes, material)`
    where `material` carries the X25519 private key, the random, and the
    advertised cipher-suite list. SNI is omitted for IPv4 / IPv6
    literals (RFC 6066 §3) and for empty hostnames.
  - `HandshakeReader`: byte-stream reassembler that consumes record-layer
    fragments and yields complete handshake messages without buffering
    the whole transcript.
  - `parse_server_hello(handshake_body)`: returns `ServerHelloFields`
    (`legacy_version`, `random`, `legacy_session_id_echo`,
    `cipher_suite`, `compression_method`, `extensions`,
    `selected_version`, `selected_group_id`, `selected_key_share`).
    Detects HelloRetryRequest via the fixed SHA-256 `random`.
  - `parse_extensions(buf)`, `parse_certificate(handshake_body)`,
    `parse_server_key_exchange_named_curve(ske_body)`: typed
    extension-block readers.
  - `cert_signature_algorithm_friendly_name(cert)`: maps X.509 OIDs to
    short names (`ed25519`, `id-ml-dsa-65`, `sha256WithRSAEncryption`,
    etc.); unknown OIDs render as `oid:1.2.3.4` with no false-confidence
    label.
  - `derive_tls13_server_handshake_keys(...)`: full RFC 8446 §7.1 key
    schedule (HKDF-Extract / Derive-Secret / HKDF-Expand-Label) over a
    transcript hash, returning `(server_handshake_key, server_handshake_iv,
    hash_name, key_len)` for AES-128-GCM-SHA256 and AES-256-GCM-SHA384.
    Hash names are stored as explicit strings in `TLS13_CIPHER_PARAMS`
    so mypy --strict is clean against `cryptography`'s `HashAlgorithm.name`
    descriptor.
  - `friendly_kex_name(group_id)` / `friendly_cipher_suite_name(suite_id)`:
    pretty labels for findings (`X25519`, `X25519MLKEM768`,
    `TLS_AES_128_GCM_SHA256`, etc.).
  - `TlsWireError`: typed parsing failure (length-prefix overflow,
    truncated record, unknown extension structure). Always surfaces as
    a fail-closed `ProbeResult.status = "handshake_failed"` rather than
    propagating to the CLI.
- `qwashed/audit/probe.py`:
  - New `NativeTlsProbe` class implementing the `Probe` ABC. `probe(target)`:
    1. Rejects non-TLS protocols up-front.
    2. Resolves and connects to `(host, port)` with `socket.create_connection`
       at the configured timeout.
    3. Calls `_handshake()` which builds a ClientHello via
       `_w.build_client_hello(...)`, sends it, and reads ServerHello
       handshake records via `_w.HandshakeReader`.
    4. Branches on `ServerHelloFields.selected_version`:
       - TLS 1.3 → `_finish_tls13(...)`: validates the X25519 key_share,
         performs ECDHE via `material.x25519_priv.exchange(peer_pub)`,
         derives server handshake keys via
         `_w.derive_tls13_server_handshake_keys(...)` over the
         transcript hash, decrypts subsequent records with AES-GCM,
         skips ChangeCipherSpec, feeds plaintext into a new
         `HandshakeReader`, and parses out the Certificate handshake
         message for signature-algorithm classification.
       - TLS 1.2 → `_finish_tls12(...)`: reads cleartext records,
         processes `Certificate` + `ServerKeyExchange` +
         `ServerHelloDone`, classifies the named curve from
         `ServerKeyExchange`.
    5. Rejects HelloRetryRequest, unsupported versions
       (SSLv3 / TLS 1.0 / 1.1) with `ProbeResult.error_detail =
       "tls_version_unsupported"`, and any `TlsWireError` /
       `OSError` / `TimeoutError` with `status = "handshake_failed"` /
       `"unreachable"` and a typed error detail.
  - `_format_tls_version(version)` helper: maps `TLS_1_3 → "TLSv1.3"`,
    `TLS_1_2 → "TLSv1.2"`, returns `None` for SSLv3 / TLS 1.0 / 1.1
    (caller falls through to `tls_version_unsupported`).
  - `NativeTlsProbe` exposed on the module's `__all__`.
  - `probe_target(...)` default `probe_impl` flipped from
    `SslyzeTlsProbe()` to `NativeTlsProbe()`.
- `qwashed/audit/cli.py`:
  - New `_probe_for_args(args) -> Probe` dispatcher: reads `args.probe`
    (`{native, stdlib, sslyze}`, default `native`) and `args.probe_timeout`
    (default `DEFAULT_TIMEOUT_SECONDS`), constructs the requested
    implementation. Unknown selectors raise `ConfigurationError`
    (`exit 2`).
  - `_audit_run(...)` now passes `probe_impl=_probe_for_args(args)` into
    `run_audit(...)` instead of the prior `probe_impl=None` (which
    silently fell back to whatever default the pipeline picked).
  - `audit run` argparse adds `--probe {native,stdlib,sslyze}` (default
    `native`) and `--probe-timeout SECONDS` (default
    `DEFAULT_TIMEOUT_SECONDS`).
- `tests/audit/test_probe.py` (+22 new tests across 7 classes):
  - `TestNativeTlsProbe` (6): round-trip against the loopback TLS
    fixture (asserts `status="ok"`, `protocol_version` ∈
    {`TLSv1.2`, `TLSv1.3`}, `cipher_suite` non-empty,
    `sig_algorithm` non-empty, `kex_algorithm` includes `X25519` for
    TLS 1.3); unreachable port; DNS failure; SSH target rejected with
    an error string pointing at `[audit-ssh]`; invalid timeout via
    `ConfigurationError`; non-TLS garbage on a plain TCP socket
    rejected as `handshake_failed`.
  - `TestTlsWireSni` (5): DNS labels accepted, IPv4 + IPv6 literals
    rejected (RFC 6066), empty hostnames rejected, non-ASCII rejected
    (punycode round-trips).
  - `TestHandshakeReader` (3): single-message read; fragmented across
    feeds; multiple handshake messages in one feed.
  - `TestParseServerHello` (1): too-short body raises `TlsWireError`.
  - `TestCertSigAlgoFriendlyName` (4): `sha256WithRSAEncryption`,
    `ed25519`, `id-ml-dsa-65` (NIST CSOR
    `2.16.840.1.101.3.4.3.18`), and an unknown OID returning
    `oid:9.9.9.9`.
  - `TestBuildClientHello` (2): emits a valid record header; SNI
    omitted for IP literals (size delta check).
  - `TestProbeTargetDefault` (1): default codepath through
    `probe_target(...)` reachable post-flip.

### Changed

- **Default TLS probe is now `NativeTlsProbe`** (hand-rolled on
  `cryptography` only; no `sslyze`, no `ssl` stdlib reliance for the
  handshake). `qwashed audit run` users with no extras installed
  (`pip install qwashed`) can now run a full PQ-posture audit without
  pulling sslyze or any other TLS library. Existing `[audit]` users
  continue to work unchanged via the meta-extra alias.
- **`[audit]` extras split** in `pyproject.toml`:
  - `audit-deep = ["sslyze>=6.0"]` — sslyze for callers who want its
    deeper enumeration (cipher-suite scan surface, vulnerability scans,
    JA3 fingerprints).
  - `audit-ssh = ["paramiko>=3.4"]` — paramiko for SSH probing.
  - `audit = ["qwashed[audit-deep,audit-ssh]"]` — meta-extra preserved
    as the v0.1 upgrade alias.
  - The base install (no extras) now ships a fully functional TLS
    probe via `cryptography` (already a core dependency).
- `qwashed audit run --probe sslyze` selects the sslyze backend when
  `[audit-deep]` is installed; raises `ConfigurationError` with an
  install-extras hint otherwise. `--probe stdlib` selects the
  v0.1-style `StdlibTlsProbe` (Python `ssl` module).

### Verified

- macOS Darwin arm64 / Python 3.13.2 with `[audit]` and `[vault]`
  extras: `pytest` 460 passing + 1 skipped (the pre-existing
  conditional sslyze-not-installed test, retained because
  `[audit-deep]` keeps the install path optional). 22 of those passes
  are new in `tests/audit/test_probe.py` (covering `NativeTlsProbe`,
  `_tls_wire.HandshakeReader`, `_tls_wire.build_client_hello`'s SNI
  rules, ServerHello parsing, certificate signature-OID friendly-name
  mapping, and the `probe_target` default).
- `mypy --strict qwashed/` clean across 28 source files (one
  informational note about an unused override block for `paramiko.*`,
  unchanged from v0.1.0). Hash-class name mypy gotcha resolved by
  storing `("sha256", 16)` / `("sha384", 32)` as explicit strings in
  `_tls_wire.TLS13_CIPHER_PARAMS` rather than relying on
  `cryptography.hashes.SHA256.name`'s descriptor.
- `ruff check .` and `ruff format --check .` clean.
- Backward compatibility: pre-existing `StdlibTlsProbe` and
  `SslyzeTlsProbe` codepaths unchanged, all v0.1 golden audit fixtures
  still byte-identical under `--deterministic`.

### Documentation

- `docs/AUDIT_GUIDE.md`: new "Choosing a TLS probe backend" section
  documenting the `--probe {native, stdlib, sslyze}` selector, the
  install-extras matrix (`[audit-deep]` for sslyze, `[audit-ssh]` for
  paramiko), and the rationale for `native` becoming the default.
- `docs/ROADMAP.md`: §3.4 marked `LANDED 2026-05-06` with implementation
  summary mirroring this CHANGELOG entry.

#### Vault format v0.2 migration path (ROADMAP §3.6) — 2026-05-05

- `qwashed/vault/store.py`:
  - Format-version constants: `FORMAT_VERSION_V01 = 1`,
    `FORMAT_VERSION_V02 = 2`, `FORMAT_VERSION_CURRENT = 2`,
    `_SUPPORTED_FORMAT_VERSIONS = frozenset({1, 2})`.
  - Blob-version byte constants: `BLOB_VERSION_V01`, `BLOB_VERSION_V02`,
    `BLOB_VERSION` (= V02). The 5th byte of every entry blob is now
    the on-disk format version, used as the dispatch discriminator
    at decode time.
  - Entry-AEAD info constants: `ENTRY_AEAD_INFO_V01`
    (`b"qwashed/vault/v0.1/entry-aead"`), `ENTRY_AEAD_INFO_V02`
    (`b"qwashed/vault/v0.2/entry-aead"`), and an
    `_entry_aead_info_for(format_version)` dispatcher.
  - `VaultManifest` and `EntryMetadata` dataclasses gain a
    `format_version: int = FORMAT_VERSION_V01` field. The field is
    *omitted* from the canonical-JSON body when `== 1`, preserving
    v0.1 byte-identical signatures.
  - `_seal_blob(..., format_version=FORMAT_VERSION_CURRENT)` threads
    the target format through `encapsulate(...)` and
    `_entry_aead_info_for(...)`, writing the correct blob-version
    byte at offset 4.
  - `_open_blob(...)` reads the blob-version byte, validates against
    `_SUPPORTED_FORMAT_VERSIONS`, and dispatches
    `decapsulate(format_version=...)` plus
    `_entry_aead_info_for(...)` accordingly.
  - New `_peek_blob_version(blob_bytes)` helper reads on-disk format
    without decrypting (used by `Vault.upgrade` for fast
    skip-already-current).
  - Sign/verify/parse helpers for manifest and metadata
    (`_sign_manifest` / `_verify_manifest` / `_parse_manifest`,
    `_sign_metadata` / `_verify_metadata` / `_parse_metadata`)
    widened to thread and validate `format_version`.
  - New `UpgradeReport` frozen dataclass:
    `(upgraded: tuple[str, ...], already_current: tuple[str, ...],
    target_format_version: int)`.
  - New `Vault.upgrade(*, target_format_version=FORMAT_VERSION_CURRENT)`
    method. Algorithm: snapshot `self.list()`; for each entry, peek
    the blob-version byte and skip if already at target; cross-check
    `meta.format_version == blob_version` (fail-closed with
    `SignatureError` on mismatch — defends against forged
    meta-vs-blob version skew); decrypt into a `bytearray` (mutable,
    scrubbable); re-seal at `target_format_version`; atomic-write new
    blob then new meta; append a signed `"upgrade"` audit-log line;
    zero the plaintext bytearray in `finally` before any disk I/O;
    rewrite the manifest at `target_format_version` only when
    something changed (idempotent no-op for already-current vaults).
- `qwashed/vault/hybrid_kem.py`:
  - `HYBRID_KEM_INFO_V01` (`b"qwashed/vault/v0.1/kem"`) and
    `HYBRID_KEM_INFO_V02` (`b"qwashed/vault/v0.2/kem"`) constants;
    `kem_info_for_format(format_version)` helper. `format_version`
    parameter threaded through `_combine`, `encapsulate`,
    `decapsulate`.
- `qwashed/vault/audit_log.py`:
  - `"upgrade"` added to the `OPS` frozenset and the `Op` `Literal`
    type. Upgrade events are now first-class audit-log entries
    (signed and hash-chained alongside `init`, `put`, `get`, `verify`,
    `list`, `export`, `recipients`).
- `qwashed/vault/cli.py`:
  - New `qwashed vault upgrade [--path PATH]` subparser and
    `_vault_upgrade` handler. Exits 1 on `SignatureError`, 2 on other
    `QwashedError`, 0 on success. Prints upgraded / already-current
    counts and the target format version.
  - `vault_subs` metavar updated to
    `{init,put,get,list,verify,upgrade,export,recipients}`.
  - Module docstring updated to list the `upgrade` subcommand.
- `tests/vault/test_format_migration.py` (NEW, 21 tests across 7
  classes):
  - `TestNewVaultIsV02` (4 tests): fresh vaults write manifest and
    entries at v0.2.
  - `TestV01ReadableByV02Reader` (4 tests): legacy entries readable
    by v0.2 reader; v0.1 manifest and meta omit the `format_version`
    field entirely (byte-identical with v0.1 signatures).
  - `TestUpgrade` (6 tests): full migration round-trip; plaintext
    byte-identical pre/post upgrade; idempotent (second upgrade is a
    no-op); audit log shows one `"upgrade"` line per migrated entry;
    original `"put"` lines preserved; no-op on already-current vault.
  - `TestMixedFormatVault` (2 tests): mixed v0.1 / v0.2 vaults
    readable; upgrade migrates only the legacy entries.
  - `TestNoPlaintextSpill` (1 test): a distinctive plaintext marker
    inserted before upgrade never appears in any vault file
    afterwards.
  - `TestDefenses` (2 tests): rejects unsupported
    `target_format_version`; rejects `meta.format_version` !=
    blob-version-byte mismatch with `SignatureError`.
  - `TestFormatVersionConstants` (2 tests): sanity checks on the
    constants block.

### Changed

- New vaults default to format v0.2 (HKDF info
  `qwashed/vault/v0.2/{kem,entry-aead}`). v0.1 vaults remain readable;
  use `qwashed vault upgrade [--path PATH]` to migrate.
- The new symbols (`UpgradeReport`, `FORMAT_VERSION_V01`,
  `FORMAT_VERSION_V02`, `FORMAT_VERSION_CURRENT`,
  `BLOB_VERSION_V01`, `BLOB_VERSION_V02`, `ENTRY_AEAD_INFO_V01`,
  `ENTRY_AEAD_INFO_V02`) are exposed on the `qwashed.vault.store` and
  `qwashed.vault.hybrid_kem` modules, following the existing convention
  of submodule access (the package `__init__.py` keeps an empty
  `__all__`).

### Verified

- macOS Darwin arm64 / Python 3.13.2 with `[audit]` and `[vault]`
  extras: `pytest` 438 passing + 1 skipped (the pre-existing
  conditional sslyze-not-installed test). 21 of those passes are new
  in `tests/vault/test_format_migration.py`. `mypy --strict qwashed/`
  clean (unchanged surface). `ruff check .` and `ruff format --check .`
  clean.
- Backward compatibility: v0.1 vaults written before this change
  continue to verify and read under v0.2 readers. The omit-when-1
  rule on the canonical-JSON body preserves v0.1 manifest / metadata
  signatures byte-identically.
- Plaintext-spill defense: the `TestNoPlaintextSpill` test scans every
  file under the vault root after upgrade for a unique 32-byte
  plaintext marker and asserts zero hits.
- Audit-log integrity: hash chain still verifies post-upgrade; the
  new `"upgrade"` op is signed under the same hybrid Ed25519 ||
  ML-DSA-65 key as every other op.

### Documentation

- `docs/VAULT_GUIDE.md`: new "Migrating v0.1 vaults to v0.2" section
  documenting the upgrade subcommand, the deprecation window, the
  re-encryption algorithm, the no-plaintext-spill guarantee, the
  defenses (unsupported target, meta-vs-blob mismatch, audit log),
  and mixed-format-vault behavior.

## [0.1.0] — 2026-04-30

First public release. The cryptographic core, HNDL auditor, and hybrid PQ
vault are functional, documented, and covered by 418 passing tests.
Treat v0.1.x as evaluation-grade software for civil-society pilots.

### Added

#### Phase 4 (docs + release) — 2026-04-30

- `docs/QUICKSTART.md`: five-minute install + first audit + first vault
  flow with cross-references to deeper guides and a "common first-run
  problems" troubleshooting section.
- `docs/AUDIT_GUIDE.md`: civil-society-IT-team operational guide for
  `qwashed audit` covering targets-file format, profile selection, exit
  codes, --deterministic mode + signing-key handling, four worked
  scenarios (newsroom, clinic, legal-aid CI, organizing campaign), the
  migration roadmap pattern, and an explicit non-features list.
- `docs/THREAT_PROFILES.md`: full reference for the threat-profile YAML
  schema, all four bundled profiles (default, journalism, healthcare,
  legal), the `score = category_weight * archival_likelihood` formula,
  the domain-monotonic / monotonic-thresholds validation invariants,
  and a "write your own profile" calibration walkthrough.
- `docs/VERIFY_RELEASE.md`: release verification flow against the
  project's Ed25519 release-signing key, covering single-file and
  bulk-`SHA256SUMS` verification, an air-gapped install workflow, and
  the explicit distinction between release verification (this doc) and
  artifact verification (`qwashed verify`).
- README: install/Quickstart sections updated for v0.1.0; status callout
  updated; cross-links to all Phase 4 guides.
- THREAT_MODEL.md version header bumped to v0.1.0.
- `RELEASE_HANDOFF.md` (root): one-shot maintainer handoff covering
  release-key generation, encrypted-disclosure-recipient publication,
  signing, tagging, and rollback procedure. Delete after v0.1.0
  publication.

### Changed

- `pyproject.toml`: `version` `0.1.0.dev0` → `0.1.0`; classifier
  `Development Status :: 2 - Pre-Alpha` → `3 - Alpha`; added `S603` to
  the `tests/**/*.py` per-file ruff ignores.
- `qwashed/__init__.py`: `__version__` `0.1.0.dev0` → `0.1.0`; status
  docstring updated.
- `qwashed/core/kdf.py`: removed redundant `cast(bytes, ...)` around
  `hash_secret_raw` (carried Phase-1 mypy warning); dropped now-unused
  `cast` import. No behavioral change.
- `qwashed/audit/probe.py`: added narrow `# type: ignore[attr-defined]`
  on the `sslyze` import (sslyze does not declare its public API in
  `__all__`; the names are part of its documented public surface).
- `tests/audit/test_probe.py`: `test_missing_sslyze_raises` now skips
  when sslyze is installed (was hard-failing in `[audit]`-extras envs).

### Verified

- v0.1.0 final quality gate green on macOS Darwin arm64 / Python
  3.13.2 with `[audit]` and `[vault]` extras installed:
  `ruff check .` clean, `ruff format --check .` clean (54 files),
  `mypy --strict qwashed/` clean (27 source files, one informational
  note about an unused override block for `paramiko.*`),
  `pytest` 417 passing + 1 skipped (the conditional sslyze-not-installed
  test).
- Phase-2 KAT vectors (FIPS 203 / FIPS 204), audit-log hash chain,
  hybrid construction cross-tests, and `qwashed verify` round-trip
  re-verified post version bump.

#### Phase 3 (vault module) — 2026-04-30

- `qwashed.vault.hybrid_kem`: `HybridKemKey` (X25519 || ML-KEM-768) and
  `hybrid_encap` / `hybrid_decap` over the
  `b"qwashed/vault/v0.1/kem"`-tagged HKDF-SHA256 KDF. Output of
  `hybrid_encap` is a ciphertext `u32_be(kem_ct_len) + kem_ct` plus a
  32-byte AEAD-ready shared secret. NIST FIPS 203 KAT vectors enforced
  in `tests/vault/test_hybrid_kem.py`. Cross-test: corrupting EITHER the
  X25519 ephemeral or the ML-KEM ciphertext fails decap with a typed
  `SignatureError`; success requires both components intact.
- `qwashed.vault.hybrid_sig`: `HybridSigningKey` /
  `HybridVerifyKey` (Ed25519 || ML-DSA-65). Signature encoding is
  `u32_be(ed25519_sig_len) + ed25519_sig + mldsa65_sig`; verification
  is fail-closed on either component. NIST FIPS 204 KAT vectors
  enforced. Cross-test: tampering with EITHER half fails verify
  (`tests/vault/test_hybrid_sig.py`).
- `qwashed.vault.audit_log`: `AuditLogWriter` and `AuditLogReader`
  implementing a SHA3-256 hash-chained, hybrid-signed JSONL log.
  `AuditLogWriter.append(op, subject)` appends a line carrying the
  prior line's hash, the canonical-JSON SHA3-256 of the new payload,
  and an Ed25519 || ML-DSA-65 signature. `AuditLogReader.__init__`
  verifies the entire chain at construction time — a tampered or
  truncated log is detected at unlock, before any vault operation
  runs. 15 unit tests covering genesis, single-line, multi-line,
  in-place tampering at every position, replay-after-truncation, and
  malformed-JSON cases.
- `qwashed.vault.store`: full file-vault implementation per build plan
  §7.7. `Vault` class with `init_vault(root, passphrase, *, memory_kib,
  time_cost, parallelism)` constructor, `unlock_vault(root, passphrase)`,
  and operations `put / get / list / verify / add_recipient /
  list_recipients / get_recipient / export`. Vault root layout:
  `manifest.json` (signed), `keys/identity.{pub,sk.enc}` (Argon2id-wrapped
  hybrid bundle), `keys/recipients/<fp>.pub`, `entries/<ulid>.{bin,meta.json}`,
  `audit_log.jsonl`. Entry blob format: `BLOB_MAGIC(b"QWEV") + version(1) +
  reserved(3) + u32_be(kem_ct_len) + kem_ct + nonce(12) + AES-256-GCM
  payload`. AEAD key derived from the hybrid shared secret via
  HKDF-SHA256 with info `b"qwashed/vault/v0.1/entry-aead"`. ULID
  identifiers (Crockford base32, 48-bit ms timestamp + 80 random bits).
  Recipient fingerprint = first 32 hex chars of `SHA-256(kem_pk||sig_pk)`.
  Atomic 0o600/0o700 writes throughout; no plaintext ever lands on disk.
  `export(ulid, recipient_fingerprint)` resolves the recipient FIRST so
  unknown fingerprints fail before any decryption occurs, then re-encrypts
  the entry to the recipient's hybrid bundle and emits a signed export
  bundle (`open_export_bundle()` provides the receiving-side helper).
  81 unit / property tests covering put/get/list, verify (clean and
  tampered), recipients, export round-trip, deterministic permissions,
  large-blob handling, and empty-vault edge cases.
- `qwashed vault` CLI subcommand tree:
  - `qwashed vault init [--root PATH]` — create a new vault. Passphrase
    via `QWASHED_VAULT_PASSPHRASE` env var or `getpass.getpass()`; never
    a CLI argument (security checklist 11.5).
  - `qwashed vault put PATH --name NAME [--root PATH]` — encrypt a file.
  - `qwashed vault get ULID -o PATH [--root PATH]` — decrypt to file.
  - `qwashed vault list [--root PATH]` — list entries.
  - `qwashed vault verify [--root PATH]` — re-verify all signatures and
    the audit-log hash chain. Exit 0 OK, 1 on any signature / chain
    failure (including tampered-audit-log detected at unlock time),
    2 on structural error.
  - `qwashed vault export ULID FINGERPRINT -o PATH` — produce a signed
    export bundle decryptable only by the named recipient.
  - `qwashed vault recipients add --kem-pk-file/-b64 ... --sig-pk-file/-b64 ... --label LABEL`
    — register a recipient public-key bundle. The `--*-pk-file` and
    `--*-pk-b64` arguments are XORed (exactly one must be supplied).
  - `qwashed vault recipients list` — show registered recipients.
  - Library-side: `qwashed.vault.store.open_export_bundle(...)` lets
    a recipient decrypt an export bundle without using the CLI.
- `docs/VAULT_GUIDE.md`: civil-society-targeted operational guide with
  four worked threat-model scenarios (journalist + sources, legal-aid
  intake, reproductive-health-clinic records, organizing-campaign contact
  lists), recovery / migration / tamper-response runbooks, and the
  Argon2id parameter override table.

### Verified

- Phase 3 quality gate green on macOS Darwin arm64 / Python 3.13.2:
  `ruff check` clean, `ruff format --check` clean (54 files),
  `mypy --strict` clean on Phase-3 code (one pre-existing
  redundant-cast warning in `qwashed/core/kdf.py:206` carried from
  Phase 1; unrelated to vault module), `pytest` 418 passing
  (1 skipped). 158 new vault tests across `audit_log` (15),
  `hybrid_kem` (22), `hybrid_sig` (15), `store` (81 covering
  put/get/list/verify/export/recipients), and the new vault CLI
  (25 covering all subcommands incl. round-trip put-export-open).
- FIPS 203 / FIPS 204 KAT vectors pass for ML-KEM-768 and ML-DSA-65.
- Hybrid construction: corrupting EITHER classical or PQ component of
  a KEM ciphertext or a signature fails verification fail-closed.
- Audit-log hash chain: tamper detection at every line position,
  including silent truncation; `AuditLogReader` verifies the full
  chain in its constructor so the vault refuses to open when the
  chain is broken.
- `qwashed vault put` / `get` round-trip: bytes-identical retrieval
  of arbitrary blobs; entry permissions 0o600 verified; vault
  directory permissions 0o700 verified.
- `qwashed vault export` round-trip: signed bundle decapsulates
  cleanly via `open_export_bundle` on the recipient side and verifies
  through the standard `qwashed verify` path.
- No private-key material in any log line, exception message, or
  `__repr__` (verified by `test_no_secret_leak`). Vault passphrase
  exclusively via `QWASHED_VAULT_PASSPHRASE` env var or
  `getpass.getpass()`; no `--passphrase` CLI argument exists.

#### Phase 2 (HNDL audit module) — 2026-04-30

- `qwashed.audit.schemas`: pydantic models for the audit pipeline rooted
  at `StrictBaseModel`. `AuditTarget` (host, port, protocol ∈ {tls,ssh},
  optional label), `ProbeResult` (negotiated TLS posture or SSH crypto
  posture, status ∈ {ok, unreachable, handshake_failed, …}), `AuditFinding`
  (target + probe + category + severity + score + rationale + ordered
  roadmap), `AuditReport` (envelope: profile name, generated_at, findings,
  aggregate_score, aggregate_severity, qwashed_version), and
  `ThreatProfile` (named scoring weights with monotonic invariants).
- `qwashed.audit.profile_loader`: loads the bundled YAML threat profiles
  (`default`, `healthcare`, `journalism`, `legal`) and arbitrary
  user-supplied YAML via `load_profile(name)` /
  `load_profile_from_path(path)`.
- `qwashed.audit.algorithm_tables`: JSON tables mapping TLS kex / TLS sig
  / SSH key-exchange / SSH host-key algorithm names to one of
  {classical, hybrid_pq, pq_only, unknown}.
- `qwashed.audit.classifier`: pure functions `classify_algorithm` /
  `classify(probe, tables) -> AuditFinding`. Fail-closed on any
  unrecognized algorithm: classification falls back to `unknown` with
  a rationale string explaining why.
- `qwashed.audit.scoring`: `score_finding(finding, profile)` produces a
  reproducible scalar score in [0, 1] from category + protocol + age,
  weighted by the supplied threat profile. `severity_for(score, profile)`
  bins to {info, low, moderate, high, critical}. `aggregate_score(...)`
  rolls per-target findings into a single audit-level score (max in
  default profile; mean and weighted-max also supported).
- `qwashed.audit.roadmap`: `build_roadmap(finding) -> list[str]` and
  `attach_roadmap(finding) -> AuditFinding` produce ordered remediation
  steps tagged by urgency ({URGENT, HIGH PRIORITY, MODERATE, LOW,
  INFORMATIONAL}); the urgency tag of `roadmap[0]` always matches the
  scored severity.
- `qwashed.audit.probe`: `Probe` ABC with three implementations.
  `StdlibTlsProbe` performs a real TLS 1.3 handshake using only
  `ssl.SSLContext` from the standard library (no external dependency
  default), enriched optionally with sslyze metadata when installed.
  `StaticProbe` returns canned `ProbeResult`s for tests / golden runs.
  `Probe` enforces a 12-test fixture suite including a loopback TLS
  server.
- `qwashed.audit.pipeline`: pure orchestrator. `audit_target(target,
  probe_impl, profile)` runs probe → classify → score → attach_roadmap.
  `run_audit(targets, profile, probe_impl, generated_at,
  qwashed_version)` rolls per-target findings into an `AuditReport`.
  Roadmap is attached after scoring so urgency tags always match final
  severity.
- `qwashed.audit.report_html`: standalone HTML report renderer, built on
  `qwashed.core.report.render_html`. No JavaScript, no remote assets,
  no third-party HTML templating engine. Severity color coding,
  per-finding rationale, ordered roadmap list. Empty audits show "No
  targets supplied". Footer toggles between "Signed by Ed25519
  fingerprint XXXX…" and "Unsigned report".
- `qwashed audit` CLI subcommand:
  - `qwashed audit run <config.yaml> [--profile NAME | --profile-file
    PATH] [--output JSON_PATH] [--html PATH] [--pdf PATH]
    [--signing-key PATH] [--deterministic]`
    Loads target list, runs the pipeline, emits canonicalized JSON
    signed with Ed25519. The JSON envelope is the standard
    `{ ..., ed25519_pubkey, signature_ed25519 }` so `qwashed verify`
    round-trips it. `--deterministic` freezes timestamp ("2026-01-01T00:00:00Z"),
    version ("0.1.0"), and signing key (all-zero seed); two consecutive
    runs produce bit-identical bytes.
  - `qwashed audit profiles` lists all bundled threat profiles with
    descriptions.
  - Exit codes: 0 success, 1 critical-severity finding, 2 structural
    error (bad config, missing profile, signing-key error, IO failure).
- `examples/audit/`: four runnable example configs
  (`civic_websites.yaml`, `healthcare_endpoints.yaml`,
  `journalism_endpoints.yaml`, `legal_endpoints.yaml`) plus a README.
- `tests/audit/test_golden.py`: 8 golden-file tests asserting
  byte-identical signed JSON across two consecutive
  `--deterministic` runs against a `StaticProbe` for each bundled
  threat profile. Regeneration helper:
  `python -m tests.audit.test_golden --regenerate`.

### Verified

- Phase 2 quality gate green on macOS Darwin arm64 / Python 3.13.2:
  `ruff check` clean, `ruff format --check` clean (44 files),
  `mypy --strict` clean (44 source files), `pytest` 260/260 passing
  across all test modules including 7 new CLI integration tests
  (round-trip through `qwashed verify`) and 8 golden-file tests.

#### Phase 1 (core infrastructure) — 2026-04-30

- `qwashed.core.errors`: typed exception hierarchy rooted at `QwashedError`
  with stable machine-readable `error_code` strings. Subclasses:
  `CanonicalizationError`, `SignatureError`, `KeyDerivationError`,
  `SchemaValidationError` (carries originating `pydantic_error`),
  `ConfigurationError`. Fail-closed posture: every public function in
  `qwashed.core` and downstream modules raises one of these on any error
  path; no silent `return None` / `return False` fallback.
- `qwashed.core.canonical`: RFC 8785 canonical JSON serialization.
  `canonicalize(obj) -> bytes` handles null, bool, int, float (with
  NaN/Inf rejection), strings (RFC 8259 short escapes plus `\uXXXX` for
  control chars), objects (UTF-16-codeunit-sorted keys with surrogate-pair
  handling for supplementary characters), arrays, tuples, and explicit
  cycle detection. `canonical_hash(obj, algo="sha256"|"sha3-256")` returns
  the hex digest of the canonical bytes.
- `qwashed.core.schemas`: `StrictBaseModel` (frozen, `extra="forbid"`,
  `str_strip_whitespace=True`, `validate_assignment=True`) as the project's
  only base model. `parse_strict()` converts pydantic `ValidationError` to
  `SchemaValidationError`. Reusable `AfterValidator`-bindable validators:
  `nonempty_str`, `b64_bytes`, `sha256_hex`, `ed25519_pubkey_b64` (32-byte
  decode check), `mldsa65_pubkey_b64` (FIPS 204 1952-byte decode check).
- `qwashed.core.kdf`: `hkdf_sha256(*, ikm, salt, info, length)` over
  `cryptography.hazmat` HKDF (RFC 5869); enforces non-empty IKM and
  RFC-cap output length (8160 bytes). `argon2id(*, password, salt,
  memory_kib, time_cost, parallelism, length)` over `argon2-cffi` with
  lazy import; OWASP-baseline defaults (64 MiB / 3 iter / 1 lane) and
  fail-closed minimums (19 MiB / 2 iter / 1 lane / 16-byte output / 16-byte
  salt). `info_for(*, module, purpose, version)` builds the canonical
  Qwashed HKDF info string `b"qwashed/<module>/<version>/<purpose>"` and
  rejects empty / slash-containing purposes to prevent namespace forgery.
- `qwashed.core.signing`: Ed25519 wrappers `SigningKey` and `VerifyKey`
  over `cryptography.hazmat.primitives.asymmetric.ed25519`. `SigningKey`
  uses slots and `__repr__` exposes only the verify-key fingerprint
  (never the seed). `VerifyKey.verify()` returns `bool` for sig mismatch
  and raises `SignatureError` only for structural failures (wrong-length
  signature, malformed key). Round-trip via `to_bytes()` / `to_b64()` /
  `from_bytes()` / `from_b64()`. Hybrid Ed25519||ML-DSA-65 deferred to
  Phase 3 (`qwashed.vault.hybrid_sig`).
- `qwashed.core.report`: pure-stdlib HTML template substitution with
  `{{ name }}` placeholders. `render_html(template, context)` HTML-escapes
  everything except `SafeString` / `mark_safe()` values; rejects
  unbalanced braces, malformed names, and unknown placeholders.
  `render_pdf(html, output_path)` does a minimal HTML → PDF render via
  lazy `reportlab` import (raises `ConfigurationError` if the optional
  dependency is missing).
- `qwashed verify <artifact.json>` CLI subcommand: parses a signed
  artifact, canonicalizes the payload (everything except signature
  fields) per RFC 8785, and verifies the embedded
  `signature_ed25519` against the embedded `ed25519_pubkey`. Exits 0 on
  valid, 1 on signature mismatch, 2 on structural / IO / parse error.

### Verified

- Phase 1 quality gate green on macOS Darwin arm64 / Python 3.13.2:
  `ruff check` clean, `ruff format --check` clean, `mypy --strict` clean
  (12 source files), `pytest` 119/119 passing across 8 test modules.

#### Phase 0 (project scaffolding) — 2026-04-30

- Apache 2.0 license (`LICENSE`) and NOTICE file with trademark statement.
- `pyproject.toml` with hatchling build backend, `qwashed[audit|vault|report|full|dev]`
  extras, ruff/mypy/pytest configuration, and `qwashed` CLI entry point.
- README, threat-model placeholder, security-disclosure policy, and contributor
  documentation skeletons.
- `.gitignore` covering Python build artifacts plus Qwashed-specific patterns
  (vault directories, signing keys, real audit artifacts) that must never be
  committed.
- GitHub Actions CI scaffold (`lint`, `test`, `typecheck` jobs) on Python
  3.11/3.12/3.13, macOS arm64 and Linux x86_64.
- Empty `qwashed.core`, `qwashed.audit`, `qwashed.vault` package skeletons.
- CLI dispatcher with `--version` and stub subcommands so `pip install -e .`
  produces a working `qwashed` command immediately.
- Smoke test asserting the package imports and exposes a version.

### Verified

- Phase 0 quality gate green on macOS Darwin arm64 / Python 3.13.2:
  `ruff check` clean, `ruff format --check` clean, `mypy --strict` clean
  (6 source files), `pytest` 10/10 passing including the `python -m qwashed`
  and console-script entry-point tests.

### Confirmed

- Python 3.13.2 available on the development machine (macOS Darwin arm64).
- `liboqs-python` 0.14.1 is the canonical PyPI package name (not `oqs-python`);
  build plan dependency name updated accordingly in `pyproject.toml`.
- `sslyze` 6.3.x is the latest TLS-probing library; v0.1 will use it.

### Decided

- TLS-probe approach: `sslyze` for v0.1 (faster to ship); hand-rolled hello
  deferred to v0.2 if sslyze maintenance becomes a risk. (Open question Q1
  in build plan §17.)

[Unreleased]: https://github.com/Subvurs/qwashed/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Subvurs/qwashed/releases/tag/v0.1.0
