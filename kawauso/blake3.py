"""Pure zero-dependency BLAKE3-256 and Kawauso attestation digest derivation."""

from __future__ import annotations

import struct
from typing import Any, List, Mapping, Optional, Tuple

KAWAUSO_NETWORK_REALM = "kawauso-mainnet-v1"

_NODE_ATTEST_DOMAIN = b"kawauso.node_attest.v2\x00"
_REALM_DOMAIN_PREFIX = b"kawauso.realm.v1\x00"
_TEE_BIND_DOMAIN = b"kawauso.tee_bind.v1\x00"

_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START = 1
_CHUNK_END = 2
_PARENT = 4
_ROOT = 8
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


def _g(s: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = (s[a] + s[b] + mx) & _MASK32
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & _MASK32
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _compress(
    cv: Tuple[int, ...],
    block_words: Tuple[int, ...],
    counter: int,
    block_len: int,
    flags: int,
) -> List[int]:
    s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _IV[0], _IV[1], _IV[2], _IV[3],
        counter & _MASK32,
        (counter >> 32) & _MASK32,
        block_len & _MASK32,
        flags & _MASK32,
    ]
    m = list(block_words)
    for rnd in range(7):
        _g(s, 0, 4, 8, 12, m[0], m[1])
        _g(s, 1, 5, 9, 13, m[2], m[3])
        _g(s, 2, 6, 10, 14, m[4], m[5])
        _g(s, 3, 7, 11, 15, m[6], m[7])
        _g(s, 0, 5, 10, 15, m[8], m[9])
        _g(s, 1, 6, 11, 12, m[10], m[11])
        _g(s, 2, 7, 8, 13, m[12], m[13])
        _g(s, 3, 4, 9, 14, m[14], m[15])
        if rnd < 6:
            m = [m[p] for p in _MSG_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def _block_words(block: bytes) -> Tuple[int, ...]:
    padded = block + b"\x00" * (64 - len(block))
    return struct.unpack("<16I", padded)


def _hash_chunk(chunk: bytes, counter: int, is_single_root: bool) -> Tuple[int, ...]:
    cv = _IV
    total_blocks = max(1, (len(chunk) + 63) // 64)
    for b in range(total_blocks):
        sub = chunk[b * 64 : (b + 1) * 64]
        flags = 0
        if b == 0:
            flags |= _CHUNK_START
        if b == total_blocks - 1:
            flags |= _CHUNK_END
            if is_single_root:
                flags |= _ROOT
        state = _compress(cv, _block_words(sub), counter, len(sub), flags)
        cv = tuple(state[:8])
    return cv


def blake3_hash(data: bytes) -> bytes:
    """Compute the standard 32-byte BLAKE3-256 digest of `data`."""
    if len(data) <= 1024:
        return struct.pack("<8I", *_hash_chunk(data, 0, True))
    stack: List[Tuple[int, ...]] = []
    total_chunks = (len(data) + 1023) // 1024
    for c in range(total_chunks - 1):
        cv = _hash_chunk(data[c * 1024 : (c + 1) * 1024], c, False)
        completed = c + 1
        while (completed & 1) == 0:
            left = stack.pop()
            cv = tuple(_compress(_IV, left + cv, 0, 64, _PARENT)[:8])
            completed >>= 1
        stack.append(cv)
    last_start = (total_chunks - 1) * 1024
    right = _hash_chunk(data[last_start:], total_chunks - 1, False)
    while len(stack) > 1:
        left = stack.pop()
        right = tuple(_compress(_IV, left + right, 0, 64, _PARENT)[:8])
    left = stack.pop()
    root = tuple(_compress(_IV, left + right, 0, 64, _PARENT | _ROOT)[:8])
    return struct.pack("<8I", *root)


def realm_domain_tag(scope: str, network_realm: str) -> bytes:
    """Matches Rust crates/p2p-discovery/src/realm.rs::realm_domain_tag."""
    return (
        _REALM_DOMAIN_PREFIX
        + scope.encode("utf-8")
        + b"\x00"
        + network_realm.strip().encode("utf-8")
        + b"\x00"
    )


def _len_prefixed(data: bytes) -> bytes:
    return struct.pack(">I", min(len(data), 0xFFFFFFFF)) + data


def _tee_kind_byte(kind: Any) -> int:
    if kind == "none":
        return 0
    if kind == "amd_sev_snp":
        return 1
    if kind == "intel_tdx":
        return 2
    raise ValueError(f"unsupported TEE kind: {kind!r}")


def attestation_signing_digest_for_realm(
    network_realm: str,
    nonce: bytes,
    release_version: str,
    binary_sha256: bytes,
    landlock_active: bool,
    seccomp_active: bool,
    ram_only: bool,
    tee: Optional[Mapping[str, Any]] = None,
) -> bytes:
    """Matches Rust crates/relay-node/src/attestation_digest.rs."""
    if len(binary_sha256) != 32:
        raise ValueError("binary_sha256 must be 32 bytes")
    flags = bytes((int(landlock_active), int(seccomp_active), int(ram_only)))
    parts: List[bytes] = [
        _NODE_ATTEST_DOMAIN,
        _len_prefixed(realm_domain_tag("node_attest", network_realm)),
        _len_prefixed(nonce),
        _len_prefixed(release_version.encode("utf-8")),
        binary_sha256,
        flags,
    ]
    if tee is not None:
        if not isinstance(tee, Mapping):
            raise ValueError("tee must be a mapping")
        kind_byte = _tee_kind_byte(tee.get("kind"))
        measurement = tee.get("measurement_hex")
        quote_b64 = tee.get("quote_b64")
        report_data = tee.get("report_data_hex")
        if (
            not isinstance(measurement, str)
            or not isinstance(quote_b64, str)
            or not isinstance(report_data, str)
        ):
            raise ValueError(
                "tee fields measurement_hex, quote_b64, and report_data_hex must be strings"
            )
        parts.append(bytes((1, kind_byte)))
        parts.append(_len_prefixed(measurement.encode("utf-8")))
        parts.append(_len_prefixed(quote_b64.encode("utf-8")))
        parts.append(_len_prefixed(report_data.encode("utf-8")))
    else:
        parts.append(b"\x00")
    return blake3_hash(b"".join(parts))


def expected_tee_report_data(ed_pk: bytes, ml_pk: bytes, binary_sha256: bytes) -> bytes:
    """Matches Rust crates/p2p-discovery/src/integrity.rs::expected_tee_report_data."""
    return blake3_hash(_TEE_BIND_DOMAIN + ed_pk + ml_pk + binary_sha256)
