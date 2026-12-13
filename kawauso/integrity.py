"""Node integrity attestation verification, quorum consensus, and quote tamper checks."""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import re
import secrets
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Generic, Iterable, List, Mapping, Optional, Sequence, Tuple, TypeVar

from .blake3 import (
    KAWAUSO_NETWORK_REALM,
    attestation_signing_digest_for_realm,
    expected_tee_report_data,
)

T = TypeVar("T")

ED25519_PK_HEX_LEN = 64
MLDSA65_PK_HEX_LEN = 3904
HYBRID_SIG_HEX_LEN = 6746
SHA256_HEX_LEN = 64
SEV_SNP_REPORT_MIN_LEN = 1184
TDX_QUOTE_MIN_LEN = 1020
TDX_TEE_TYPE = 0x00000081
MIN_NONCE_BYTES = 16
MAX_NONCE_BYTES = 64
MAX_RESPONSE_BYTES = 2 * 1024 * 1024

_HEX_RE = re.compile(r"^[0-9a-f]+$")
_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_POS_INT_RE = re.compile(r"^\d+$")

SignatureVerifier = Callable[[bytes, bytes, bytes], bool]
TeeSignatureVerifier = Callable[[str, bytes, bytes, bytes], bool]


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on HTTP 3xx redirects to prevent SSRF and header leaks."""

    def redirect_request(  # type: ignore[override]
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> Any:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirects are disabled (status {code})",
            headers,
            fp,
        )


def build_no_redirect_opener() -> urllib.request.OpenerDirector:
    """Create a urllib opener that refuses all HTTP 3xx redirects."""
    return urllib.request.build_opener(NoRedirectHandler())


def parse_and_validate_tee_quote(
    kind: Any, quote_b64: Any
) -> Tuple[Optional[Tuple[bytes, bytes, bytes]], Optional[str]]:
    """Decode `quote_b64` and validate hardware quote structure, debug flags, and signature bytes.

    Returns `((raw_bytes, report_data_32, measurement_48), None)` on success,
    or `(None, reason)` on failure. Rejects `kind == "none"` or unknown.
    """
    if kind not in ("amd_sev_snp", "intel_tdx"):
        return None, "TEE kind 'none' or unknown is not allowed when tee is present"
    if not isinstance(quote_b64, str) or not quote_b64.strip():
        return None, "invalid TEE quote_b64 base64 encoding"
    clean_b64 = quote_b64.strip()
    if len(clean_b64) % 4 != 0:
        return None, "invalid TEE quote_b64 base64 encoding"
    try:
        raw = base64.b64decode(clean_b64, validate=True)
    except (binascii.Error, ValueError):
        return None, "invalid TEE quote_b64 base64 encoding"

    if kind == "amd_sev_snp":
        if len(raw) < SEV_SNP_REPORT_MIN_LEN:
            return None, f"invalid AMD SEV-SNP report length ({len(raw)} < {SEV_SNP_REPORT_MIN_LEN})"
        (version,) = struct.unpack_from("<I", raw, 0)
        if version != 2:
            return None, f"unsupported AMD SEV-SNP report version ({version}, expected 2)"
        (policy,) = struct.unpack_from("<Q", raw, 0x08)
        if (policy & (1 << 19)) != 0:
            return None, "AMD SEV-SNP debug policy bit must be 0"
        sig_r = raw[0x2A0:0x2E8]
        sig_s = raw[0x2E8:0x330]
        if not any(sig_r) or not any(sig_s):
            return None, "AMD SEV-SNP report signature bytes missing"
        return (raw, raw[0x50:0x70], raw[0x90:0xC0]), None

    # intel_tdx (DCAP Quote v4)
    if len(raw) < TDX_QUOTE_MIN_LEN:
        return None, f"invalid Intel TDX quote length ({len(raw)} < {TDX_QUOTE_MIN_LEN})"
    (version,) = struct.unpack_from("<H", raw, 0)
    (tee_type,) = struct.unpack_from("<I", raw, 4)
    if version != 4 or tee_type != TDX_TEE_TYPE:
        return None, "invalid Intel TDX quote header (expected version=4, tee_type=0x81)"
    (td_attributes,) = struct.unpack_from("<Q", raw, 168)
    if (td_attributes & 1) != 0:
        return None, "Intel TDX debug attribute bit must be 0"
    (sig_len,) = struct.unpack_from("<I", raw, 632)
    if sig_len < 64 or len(raw) < 636 + sig_len:
        return None, "truncated Intel TDX quote signature"
    if not any(raw[636 : 636 + sig_len]):
        return None, "Intel TDX quote signature bytes missing"
    return (raw, raw[568:600], raw[184:232]), None


def _normalize_hex(raw: str) -> str:
    trimmed = raw.strip().lower()
    return trimmed[2:] if trimmed.startswith("0x") else trimmed


def _is_exact_hex(raw: str, expected_len: int) -> bool:
    clean = _normalize_hex(raw)
    return len(clean) == expected_len and bool(_HEX_RE.match(clean))


def _decode_exact_hex(raw: Any, expected_bytes: int) -> Optional[bytes]:
    if not isinstance(raw, str):
        return None
    clean = _normalize_hex(raw)
    if len(clean) != expected_bytes * 2 or not _HEX_RE.match(clean):
        return None
    return bytes.fromhex(clean)


def validate_base_url(base_url: str, *, allow_loopback: bool = True) -> str:
    """Validate base_url scheme: permits https://, http://*.onion, or explicit loopback http://."""
    trimmed = base_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(trimmed)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"Invalid base_url (missing host): {base_url}")
    if scheme == "https":
        return trimmed
    if scheme == "http":
        if host.endswith(".onion"):
            return trimmed
        if allow_loopback and host in ("127.0.0.1", "localhost", "::1"):
            return trimmed
        raise ValueError(
            f"Unsupported http:// host {host!r} (only .onion or loopback permitted)"
        )
    raise ValueError(
        f"Unsupported URL scheme {scheme!r} (expected https:// or http://*.onion)"
    )


def validate_tor_socks5_proxy(proxy_url: str) -> str:
    """Ensure Tor proxy URL uses socks5h:// (remote DNS) with host and port."""
    trimmed = proxy_url.strip()
    parsed = urllib.parse.urlparse(trimmed)
    if parsed.scheme.lower() != "socks5h":
        raise ValueError("tor_socks5_proxy must use socks5h:// scheme to prevent DNS leaks")
    if not parsed.hostname or parsed.port is None:
        raise ValueError("tor_socks5_proxy must include host and port")
    return trimmed


def read_bounded_response(resp: Any, max_bytes: int = MAX_RESPONSE_BYTES) -> bytes:
    """Read an HTTP response body while enforcing a hard `max_bytes` cap (default 2 MiB)."""
    raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"HTTP response body exceeded maximum allowed size ({max_bytes} bytes)")
    return raw


def _verify_ed25519_with_cryptography(ed_pk: bytes, digest: bytes, ed_sig: bytes) -> Optional[bool]:
    """Return True/False using `cryptography` if installed, or None if unavailable."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return None
    try:
        pub = Ed25519PublicKey.from_public_bytes(ed_pk)
        pub.verify(ed_sig, digest)
        return True
    except (InvalidSignature, ValueError):
        return False


def _normalize_address(addr: str) -> str:
    trimmed = addr.strip()
    return trimmed.lower() if _EVM_ADDR_RE.match(trimmed) else trimmed


def _parse_non_neg_int(value: int | str) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    trimmed = value.strip()
    if not _POS_INT_RE.match(trimmed):
        return None
    return int(trimmed)


@dataclass
class NodeIntegrityVerdict:
    ok: bool
    base_url: str
    nonce: str
    network_realm: Optional[str] = None
    release_version: Optional[str] = None
    binary_sha256: Optional[str] = None
    tracking_headers_detected: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    attestation: Optional[Dict[str, Any]] = None


@dataclass
class QuorumConsensusResult(Generic[T]):
    ok: bool
    consensus: Optional[T] = None
    agreeing_operators: List[str] = field(default_factory=list)
    dissenting_operators: List[str] = field(default_factory=list)
    unique_operators: int = 0
    reason: Optional[str] = None


@dataclass
class QuoteTamperVerdict:
    ok: bool
    reasons: List[str] = field(default_factory=list)


def verify_node_before_use(
    base_url: str,
    *,
    approved_binary_hashes: Optional[Iterable[str]] = None,
    allow_unpinned_binary_hash: bool = False,
    expected_realm: str = KAWAUSO_NETWORK_REALM,
    nonce_hex: Optional[str] = None,
    require_tee: bool = False,
    approved_tee_measurements: Optional[Iterable[str]] = None,
    require_no_store_cache_control: bool = True,
    ed25519_verifier: Optional[SignatureVerifier] = None,
    mldsa65_verifier: Optional[SignatureVerifier] = None,
    tee_signature_verifier: Optional[TeeSignatureVerifier] = None,
    allow_unverified_crypto: bool = False,
    timeout_secs: float = 8.0,
    opener: Optional[urllib.request.OpenerDirector] = None,
) -> NodeIntegrityVerdict:
    """Challenge GET /v1/node/attestation?nonce=<hex> before trusting a community node."""
    nonce = _normalize_hex(nonce_hex) if nonce_hex else secrets.token_hex(32)
    reasons: List[str] = []
    tracking_headers: List[str] = []

    try:
        clean_base = validate_base_url(base_url, allow_loopback=True)
    except ValueError as exc:
        return NodeIntegrityVerdict(
            ok=False,
            base_url=base_url.rstrip("/"),
            nonce=nonce,
            reasons=[str(exc)],
        )

    try:
        nonce_bytes = bytes.fromhex(nonce)
    except ValueError:
        nonce_bytes = b""
    if len(nonce_bytes) < MIN_NONCE_BYTES or len(nonce_bytes) > MAX_NONCE_BYTES:
        return NodeIntegrityVerdict(
            ok=False,
            base_url=clean_base,
            nonce=nonce,
            reasons=["nonce must be 16..=64 bytes of hex"],
        )

    has_allowlist = approved_binary_hashes is not None
    approved_set = (
        {_normalize_hex(h) for h in approved_binary_hashes if h and h.strip()}
        if approved_binary_hashes is not None
        else set()
    )
    if not approved_set and (not allow_unpinned_binary_hash or has_allowlist):
        return NodeIntegrityVerdict(
            ok=False,
            base_url=clean_base,
            nonce=nonce,
            reasons=["approved_binary_hashes allowlist is empty"],
        )

    url = f"{clean_base}/v1/node/attestation?nonce={urllib.parse.quote(nonce, safe='')}"
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "Cache-Control": "no-store"},
        method="GET",
    )
    http = opener or build_no_redirect_opener()
    status_code: int
    headers: Mapping[str, str]
    body_text: str
    try:
        with http.open(req, timeout=timeout_secs) as resp:
            status_code = resp.status
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body_text = read_bounded_response(resp, MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        try:
            status_code = err.code
            headers = {k.lower(): v for k, v in (err.headers.items() if err.headers else [])}
            body_text = read_bounded_response(err, MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
        finally:
            err.close()
    except Exception as exc:  # noqa: BLE001
        return NodeIntegrityVerdict(
            ok=False,
            base_url=clean_base,
            nonce=nonce,
            reasons=[f"attestation request failed: {exc}"],
        )

    for forbidden in ("set-cookie", "etag"):
        if forbidden in headers:
            tracking_headers.append(forbidden)
            reasons.append(f"forbidden tracking header present: {forbidden}")

    if require_no_store_cache_control:
        cc = headers.get("cache-control", "").lower()
        if "no-store" not in cc:
            reasons.append("missing Cache-Control: no-store header")

    if 300 <= status_code < 400:
        reasons.append(f"HTTP redirects are disabled (attestation endpoint returned HTTP {status_code})")
        return NodeIntegrityVerdict(
            ok=False,
            base_url=clean_base,
            nonce=nonce,
            tracking_headers_detected=tracking_headers,
            reasons=reasons,
        )
    if status_code < 200 or status_code >= 300:
        reasons.append(f"attestation endpoint returned HTTP {status_code}")
        return NodeIntegrityVerdict(
            ok=False,
            base_url=clean_base,
            nonce=nonce,
            tracking_headers_detected=tracking_headers,
            reasons=reasons,
        )

    try:
        att = json.loads(body_text)
        if not isinstance(att, dict):
            raise ValueError("attestation body must be a JSON object")
    except Exception:  # noqa: BLE001
        reasons.append("invalid JSON attestation body")
        return NodeIntegrityVerdict(
            ok=False,
            base_url=clean_base,
            nonce=nonce,
            tracking_headers_detected=tracking_headers,
            reasons=reasons,
        )

    claimed_realm = att.get("network_realm")
    clean_realm = claimed_realm.strip() if isinstance(claimed_realm, str) else ""
    clean_expected_realm = expected_realm.strip()
    if not clean_realm or not clean_expected_realm or clean_realm != clean_expected_realm:
        reasons.append(
            f"network_realm mismatch (expected {clean_expected_realm}, got {clean_realm or '<missing>'})"
        )

    resp_nonce = att.get("nonce")
    if not isinstance(resp_nonce, str) or _normalize_hex(resp_nonce) != nonce:
        reasons.append("attestation nonce echo mismatch")

    raw_sha = att.get("binary_sha256")
    binary_sha256 = _normalize_hex(raw_sha) if isinstance(raw_sha, str) else ""
    bin_bytes = _decode_exact_hex(binary_sha256, 32)
    if bin_bytes is None:
        reasons.append("invalid binary_sha256 hex")
    elif approved_set and binary_sha256 not in approved_set:
        reasons.append("binary_sha256 is not in the approved release allowlist")

    if att.get("landlock_active") is not True:
        reasons.append("landlock_active must be true")
    if att.get("seccomp_active") is not True:
        reasons.append("seccomp_active must be true")
    if att.get("ram_only") is not True:
        reasons.append("ram_only must be true")

    ed_pk = _decode_exact_hex(att.get("pubkey_ed25519"), ED25519_PK_HEX_LEN // 2)
    if ed_pk is None:
        reasons.append("invalid pubkey_ed25519 hex")
    ml_pk = _decode_exact_hex(att.get("pubkey_mldsa65"), MLDSA65_PK_HEX_LEN // 2)
    if ml_pk is None:
        reasons.append("invalid pubkey_mldsa65 hex")
    sig_bytes = _decode_exact_hex(att.get("signature_hybrid"), HYBRID_SIG_HEX_LEN // 2)
    if sig_bytes is None:
        reasons.append("invalid signature_hybrid hex")

    raw_release_version = att.get("release_version")
    release_version = raw_release_version if isinstance(raw_release_version, str) else None
    if release_version is None:
        reasons.append("invalid release_version")

    tee = att.get("tee")
    tee_valid_for_digest = tee is None or isinstance(tee, Mapping)
    if not tee_valid_for_digest:
        reasons.append("invalid tee attestation object")

    if (
        clean_realm
        and release_version is not None
        and bin_bytes is not None
        and ed_pk is not None
        and ml_pk is not None
        and sig_bytes is not None
        and tee_valid_for_digest
    ):
        digest: Optional[bytes] = None
        try:
            digest = attestation_signing_digest_for_realm(
                clean_realm,
                nonce_bytes,
                release_version,
                bin_bytes,
                att.get("landlock_active") is True,
                att.get("seccomp_active") is True,
                att.get("ram_only") is True,
                tee if isinstance(tee, Mapping) else None,
            )
        except ValueError as exc:
            reasons.append(str(exc))
        if digest is not None:
            ed_sig = sig_bytes[:64]
            ml_sig = sig_bytes[64:]
            if ed25519_verifier is not None:
                if not ed25519_verifier(ed_pk, digest, ed_sig):
                    reasons.append("invalid Ed25519 attestation signature")
            else:
                crypto_res = _verify_ed25519_with_cryptography(ed_pk, digest, ed_sig)
                if crypto_res is False:
                    reasons.append("invalid Ed25519 attestation signature")
                elif crypto_res is None and not allow_unverified_crypto:
                    reasons.append(
                        "Ed25519 verifier unavailable (install 'cryptography' or provide ed25519_verifier)"
                    )
            if mldsa65_verifier is not None:
                if not mldsa65_verifier(ml_pk, digest, ml_sig):
                    reasons.append("invalid ML-DSA-65 attestation signature")
            elif not allow_unverified_crypto:
                reasons.append("ML-DSA-65 verifier unavailable")

    if tee is None:
        if require_tee:
            reasons.append("hardware TEE attestation required")
    elif isinstance(tee, Mapping):
        tee_kind = tee.get("kind")
        parsed_quote, quote_err = parse_and_validate_tee_quote(tee_kind, tee.get("quote_b64"))
        if quote_err is not None or parsed_quote is None:
            reasons.append(quote_err or "invalid TEE quote")
        else:
            raw_quote, embedded_rd, embedded_m = parsed_quote
            measurement = tee.get("measurement_hex")
            report_data = tee.get("report_data_hex")
            rd_bytes = _decode_exact_hex(report_data, 32)
            if rd_bytes is None:
                reasons.append("invalid TEE report_data_hex")
            else:
                if not hmac.compare_digest(rd_bytes, embedded_rd):
                    reasons.append("TEE quote embedded report_data does not match report_data_hex")
                if ed_pk is not None and ml_pk is not None and bin_bytes is not None:
                    expected_rd = expected_tee_report_data(ed_pk, ml_pk, bin_bytes)
                    if not hmac.compare_digest(rd_bytes, expected_rd) or not hmac.compare_digest(
                        embedded_rd, expected_rd
                    ):
                        reasons.append("TEE report_data_hex binding mismatch")

            m_bytes = _decode_exact_hex(measurement, 48)
            if m_bytes is None:
                reasons.append("invalid TEE measurement_hex (expected 48 bytes)")
            elif not hmac.compare_digest(m_bytes, embedded_m):
                reasons.append("TEE quote embedded measurement does not match measurement_hex")

            if approved_tee_measurements is not None:
                tee_set = {
                    _normalize_hex(m) for m in approved_tee_measurements if m and m.strip()
                }
                if not isinstance(measurement, str) or _normalize_hex(measurement) not in tee_set:
                    reasons.append("TEE measurement_hex is not allowlisted")

            if tee_signature_verifier is not None:
                try:
                    tee_sig_ok = bool(
                        tee_signature_verifier(str(tee_kind), raw_quote, embedded_m, embedded_rd)
                    )
                except Exception:  # noqa: BLE001
                    tee_sig_ok = False
                if not tee_sig_ok:
                    reasons.append("invalid TEE hardware quote signature")
            elif require_tee and not allow_unverified_crypto:
                reasons.append("TEE hardware signature verifier required when requireTee=true")

    return NodeIntegrityVerdict(
        ok=len(reasons) == 0,
        base_url=clean_base,
        nonce=nonce,
        network_realm=clean_realm or None,
        release_version=att.get("release_version") if isinstance(att.get("release_version"), str) else None,
        binary_sha256=binary_sha256,
        tracking_headers_detected=tracking_headers,
        reasons=reasons,
        attestation=att,
    )


def verify_quorum_consensus(
    observations: Sequence[tuple[str, T]],
    *,
    min_quorum: int = 2,
    serialize: Optional[Callable[[T], str]] = None,
) -> QuorumConsensusResult[T]:
    """Require >= 2 disjoint operators to reach strict majority consensus."""
    required = max(2, min_quorum)
    to_key = serialize or (lambda v: json.dumps(v, sort_keys=True))
    by_op: Dict[str, Optional[tuple[str, T]]] = {}

    for operator_id, value in observations:
        if not isinstance(operator_id, str):
            return QuorumConsensusResult(
                ok=False,
                agreeing_operators=[],
                dissenting_operators=sorted(by_op.keys()),
                unique_operators=len(by_op),
                reason="invalid empty or untrimmed operator_id",
            )
        op = operator_id.strip()
        if not op or op != operator_id:
            return QuorumConsensusResult(
                ok=False,
                agreeing_operators=[],
                dissenting_operators=sorted(by_op.keys()),
                unique_operators=len(by_op),
                reason="invalid empty or untrimmed operator_id",
            )
        key = to_key(value)
        if op not in by_op:
            by_op[op] = (key, value)
        else:
            existing = by_op[op]
            if existing is not None and existing[0] != key:
                by_op[op] = None

    unique_ops = len(by_op)
    if unique_ops < required:
        return QuorumConsensusResult(
            ok=False,
            agreeing_operators=[],
            dissenting_operators=sorted(by_op.keys()),
            unique_operators=unique_ops,
            reason=f"insufficient disjoint operators: need {required}, got {unique_ops}",
        )

    counts: Dict[str, tuple[int, T]] = {}
    for entry in by_op.values():
        if entry is None:
            continue
        k, val = entry
        prev = counts.get(k)
        counts[k] = (prev[0] + 1, prev[1]) if prev else (1, val)

    best_key: Optional[str] = None
    best_count = 0
    best_val: Optional[T] = None
    for k, (cnt, val) in counts.items():
        if cnt > best_count:
            best_key = k
            best_count = cnt
            best_val = val

    if best_key is None or best_count < required or best_count * 2 <= unique_ops:
        return QuorumConsensusResult(
            ok=False,
            agreeing_operators=[],
            dissenting_operators=sorted(by_op.keys()),
            unique_operators=unique_ops,
            reason="no strict majority consensus across disjoint operators",
        )

    agreeing = sorted(op for op, e in by_op.items() if e is not None and e[0] == best_key)
    dissenting = sorted(op for op, e in by_op.items() if e is None or e[0] != best_key)
    return QuorumConsensusResult(
        ok=True,
        consensus=best_val,
        agreeing_operators=agreeing,
        dissenting_operators=dissenting,
        unique_operators=unique_ops,
    )


def verify_quote_tamper_free(
    quote: Mapping[str, Any],
    *,
    expected_recipient: str,
    max_fee_bps: int,
    now_unix: Optional[int] = None,
) -> QuoteTamperVerdict:
    """Verify recipient, fee caps, minimum output, and expiry locally before signing a swap."""
    reasons: List[str] = []
    want = _normalize_address(expected_recipient)
    got = _normalize_address(str(quote.get("recipient", "")))
    if not want:
        reasons.append("expected_recipient is empty")
    elif got != want:
        reasons.append("quote recipient does not match expected_recipient")

    if "calldata_recipient" in quote and quote["calldata_recipient"] is not None:
        if _normalize_address(str(quote["calldata_recipient"])) != want:
            reasons.append("calldata_recipient does not match expected_recipient")

    aff_fee = quote.get("affiliate_fee_bps")
    if max_fee_bps < 0:
        reasons.append("max_fee_bps must be non-negative")
    elif not isinstance(aff_fee, (int, float)) or isinstance(aff_fee, bool) or aff_fee < 0:
        reasons.append("affiliate_fee_bps must be a non-negative number")
    elif aff_fee > max_fee_bps:
        reasons.append(f"affiliate_fee_bps ({aff_fee}) exceeds max_fee_bps ({max_fee_bps})")

    if "protocol_fee_bps" in quote and quote["protocol_fee_bps"] is not None:
        proto_fee = quote["protocol_fee_bps"]
        if not isinstance(proto_fee, (int, float)) or isinstance(proto_fee, bool) or proto_fee < 0:
            reasons.append("protocol_fee_bps must be a non-negative number")
        elif isinstance(aff_fee, (int, float)) and not isinstance(aff_fee, bool):
            if aff_fee + proto_fee > max_fee_bps:
                reasons.append(
                    f"total fee ({aff_fee + proto_fee} bps) exceeds max_fee_bps ({max_fee_bps})"
                )

    if "min_amount_out" in quote and quote["min_amount_out"] is not None:
        min_out = _parse_non_neg_int(quote["min_amount_out"])
        if min_out is None or min_out <= 0:
            reasons.append("min_amount_out must be a positive integer")
        elif "amount_out" in quote and quote["amount_out"] is not None:
            out = _parse_non_neg_int(quote["amount_out"])
            if out is None or min_out > out:
                reasons.append("min_amount_out exceeds amount_out")

    if "expires_at_unix" in quote and quote["expires_at_unix"] is not None:
        current = now_unix if now_unix is not None else int(time.time())
        if int(quote["expires_at_unix"]) <= current:
            reasons.append("quote has already expired")

    return QuoteTamperVerdict(ok=len(reasons) == 0, reasons=reasons)
