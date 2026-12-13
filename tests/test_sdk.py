"""Unit tests for the hardened Kawauso Python SDK."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import os
import struct
import sys
import threading
import time
import unittest
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from kawauso import (
    DEFAULT_POW_BITS,
    KAWAUSO_NETWORK_REALM,
    KawausoApiError,
    KawausoClient,
    NodeAttestationError,
    attestation_signing_digest_for_realm,
    blake3_hash,
    expected_tee_report_data,
    format_signature_header,
    parse_pow_bits_header,
    sign_webhook,
    solve_pow_header,
    validate_base_url,
    validate_tor_socks5_proxy,
    verify_node_before_use,
    verify_quorum_consensus,
    verify_quote_tamper_free,
    verify_webhook_signature,
)

APPROVED_SHA = "ab" * 32
TEE_MEASUREMENT = "cc" * 48
VALID_ED_PK = "11" * 32
VALID_MLDSA_PK = "22" * 1952


def _build_sev_snp_quote(
    report_data: bytes, measurement: bytes, *, debug: bool = False
) -> str:
    raw = bytearray(1184)
    struct.pack_into("<I", raw, 0, 2)
    if debug:
        struct.pack_into("<Q", raw, 0x08, 1 << 19)
    raw[0x50:0x70] = report_data
    raw[0x90:0xC0] = measurement
    raw[0x2A0:0x2E8] = b"\x11" * 72
    raw[0x2E8:0x330] = b"\x22" * 72
    return base64.b64encode(bytes(raw)).decode("ascii")


def _build_tdx_quote(
    report_data: bytes, measurement: bytes, *, debug: bool = False
) -> str:
    raw = bytearray(1020)
    struct.pack_into("<H", raw, 0, 4)
    struct.pack_into("<I", raw, 4, 0x81)
    if debug:
        struct.pack_into("<Q", raw, 168, 1)
    raw[184:232] = measurement
    raw[568:600] = report_data
    struct.pack_into("<I", raw, 632, 384)
    raw[636:1020] = b"\x33" * 384
    return base64.b64encode(bytes(raw)).decode("ascii")


def _mock_sign_digest(digest: bytes) -> str:
    ed_sig = hashlib.sha512(b"test-ed-key:" + digest).digest()
    ml_sig = hashlib.sha512(b"test-ml-key:" + digest).digest() + bytes(3309 - 64)
    return (ed_sig + ml_sig).hex()


def _mock_ed25519_verifier(ed_pk: bytes, digest: bytes, ed_sig: bytes) -> bool:
    if ed_pk != bytes.fromhex(VALID_ED_PK):
        return False
    expected = hashlib.sha512(b"test-ed-key:" + digest).digest()
    return hmac.compare_digest(ed_sig, expected)


def _mock_mldsa65_verifier(ml_pk: bytes, digest: bytes, ml_sig: bytes) -> bool:
    if ml_pk != bytes.fromhex(VALID_MLDSA_PK):
        return False
    expected = hashlib.sha512(b"test-ml-key:" + digest).digest() + bytes(3309 - 64)
    return hmac.compare_digest(ml_sig, expected)


def _mock_tee_sig_verifier(
    kind: str, quote_bytes: bytes, _measurement: bytes, _report_data: bytes
) -> bool:
    return (kind == "amd_sev_snp" and len(quote_bytes) >= 1184) or (
        kind == "intel_tdx" and len(quote_bytes) >= 1020
    )


class _MockKawausoHandler(http.server.BaseHTTPRequestHandler):
    pow_challenges_seen = 0
    attestations_seen = 0
    last_quote_body: dict = {}
    last_build_body: dict = {}
    inject_tracking_header = False
    seen_tor_header = False
    override_realm: str | None = None
    forge_sig = False
    tamper_release = False
    strip_tee = False
    tee_mode = "sev"
    pow_bits_header: str | None = "10"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(
        self,
        status: int,
        payload: dict,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _check_tor_header(self) -> None:
        if self.headers.get("X-Kawauso-Tor-Proxy") is not None:
            type(self).seen_tor_header = True

    def do_GET(self) -> None:  # noqa: N802
        self._check_tor_header()
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/v1/redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/evil")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return

        if parsed.path == "/v1/node/attestation":
            type(self).attestations_seen += 1
            params = urllib.parse.parse_qs(parsed.query)
            nonce = params.get("nonce", [""])[0]
            realm = self.override_realm or KAWAUSO_NETWORK_REALM
            report_data_bytes = expected_tee_report_data(
                bytes.fromhex(VALID_ED_PK),
                bytes.fromhex(VALID_MLDSA_PK),
                bytes.fromhex(APPROVED_SHA),
            )
            measurement_bytes = bytes.fromhex(TEE_MEASUREMENT)
            if self.tee_mode == "tdx":
                tee_obj: dict | None = {
                    "kind": "intel_tdx",
                    "measurement_hex": TEE_MEASUREMENT,
                    "quote_b64": _build_tdx_quote(report_data_bytes, measurement_bytes),
                    "report_data_hex": report_data_bytes.hex(),
                }
            elif self.tee_mode == "tdx_debug":
                tee_obj = {
                    "kind": "intel_tdx",
                    "measurement_hex": TEE_MEASUREMENT,
                    "quote_b64": _build_tdx_quote(
                        report_data_bytes, measurement_bytes, debug=True
                    ),
                    "report_data_hex": report_data_bytes.hex(),
                }
            elif self.tee_mode == "sev_debug":
                tee_obj = {
                    "kind": "amd_sev_snp",
                    "measurement_hex": TEE_MEASUREMENT,
                    "quote_b64": _build_sev_snp_quote(
                        report_data_bytes, measurement_bytes, debug=True
                    ),
                    "report_data_hex": report_data_bytes.hex(),
                }
            elif self.tee_mode == "none":
                tee_obj = {
                    "kind": "none",
                    "measurement_hex": "",
                    "quote_b64": "",
                    "report_data_hex": "",
                }
            else:
                tee_obj = {
                    "kind": "amd_sev_snp",
                    "measurement_hex": TEE_MEASUREMENT,
                    "quote_b64": _build_sev_snp_quote(report_data_bytes, measurement_bytes),
                    "report_data_hex": report_data_bytes.hex(),
                }
            digest = attestation_signing_digest_for_realm(
                realm,
                bytes.fromhex(nonce),
                "0.1.0",
                bytes.fromhex(APPROVED_SHA),
                True,
                True,
                True,
                tee_obj,
            )
            sig_hex = ("00" * 3373) if self.forge_sig else _mock_sign_digest(digest)
            extra = {"Set-Cookie": "track=1"} if self.inject_tracking_header else None
            payload = {
                "network_realm": realm,
                "release_version": "9.9.9-evil" if self.tamper_release else "0.1.0",
                "binary_sha256": APPROVED_SHA,
                "landlock_active": True,
                "seccomp_active": True,
                "ram_only": True,
                "nonce": nonce,
                "pubkey_ed25519": VALID_ED_PK,
                "pubkey_mldsa65": VALID_MLDSA_PK,
                "signature_hybrid": sig_hex,
            }
            if not self.strip_tee:
                payload["tee"] = tee_obj
            self._send_json(200, payload, extra_headers=extra)
            return

        if parsed.path.startswith("/v1/status/"):
            swap_id = parsed.path.removeprefix("/v1/status/")
            self._send_json(
                200,
                {
                    "tx_or_request_id": swap_id,
                    "status": "completed",
                    "settlement_rail": "native_xmr",
                    "mode": "deep_pool",
                    "confirmations": 10,
                    "required_confirmations": 10,
                    "amount_in": "250.00",
                    "amount_out": "1.250000000000",
                    "tx_hash": "0xdeadbeef",
                    "updated_at_unix": 1700000500,
                },
            )
            return

        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        self._check_tor_header()
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

        if self.path == "/v1/auth/challenge":
            self._send_json(
                200,
                {
                    "nonce": "nonce_abc123",
                    "challenge_domain": "kawauso.auth.v1",
                    "expires_at_unix": 1700000060,
                },
            )
            return

        if self.path == "/v1/auth/verify":
            self._send_json(
                200,
                {
                    "session_token": "kaw_session_xyz",
                    "expires_at_unix": 1700003600,
                },
            )
            return

        if self.path == "/v1/quotes":
            pow_hdr = self.headers.get("X-Kawauso-Pow")
            if not pow_hdr:
                type(self).pow_challenges_seen += 1
                extra_pow = {"X-Kawauso-Pow-Challenge": "kawauso-pow-v1.test"}
                if self.pow_bits_header is not None:
                    extra_pow["X-Kawauso-Pow-Bits"] = self.pow_bits_header
                self._send_json(429, {"error": "rate limit"}, extra_headers=extra_pow)
                return
            digest = hashlib.sha256(pow_hdr.encode("utf-8")).digest()
            expected_bits = parse_pow_bits_header(self.pow_bits_header)
            full_b = expected_bits // 8
            rem_b = expected_bits % 8
            assert all(digest[i] == 0 for i in range(full_b))
            if rem_b:
                assert (digest[full_b] & ((0xFF << (8 - rem_b)) & 0xFF)) == 0
            type(self).last_quote_body = body
            self._send_json(
                200,
                {
                    "request_id": "req_001",
                    "pair_class": "xmr",
                    "best": {
                        "provider": "trocador",
                        "route_id": "rt_1",
                        "pair_class": "xmr",
                        "amount_out": "1.25",
                        "min_amount_out": "1.20",
                        "estimated_duration_secs": 420,
                        "affiliate_fee_bps": 200,
                        "positive_slippage_split_bps": 5000,
                        "requires_tor": True,
                    },
                    "candidates": [],
                    "expires_at_unix": 1700000300,
                },
            )
            return

        if self.path == "/v1/swap/build":
            type(self).last_build_body = body
            self._send_json(
                200,
                {
                    "swap_id": "swp_001",
                    "deposit_address": "0x1111111111111111111111111111111111111111",
                    "deposit_chain": "ethereum",
                    "deposit_asset": "USDC",
                    "expected_amount_in": "250.00",
                    "min_amount_out": "1.20",
                    "expires_at_unix": 1700000900,
                },
            )
            return

        if self.path == "/v1/sidecar/relay":
            if self.headers.get("Authorization") != "Bearer kaw_session_xyz":
                self._send_json(401, {"error": "unauthorized"})
                return
            self._send_json(
                200,
                {
                    "relayed": True,
                    "event_id": body["event"]["event_id"],
                    "status_code": 200,
                    "buffered_in_ram": False,
                },
            )
            return

        self._send_json(404, {"error": "not found"})


class TestKawausoPythonSdk(unittest.TestCase):
    server: http.server.ThreadingHTTPServer
    thread: threading.Thread
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockKawausoHandler)
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _MockKawausoHandler.pow_challenges_seen = 0
        _MockKawausoHandler.attestations_seen = 0
        _MockKawausoHandler.last_quote_body = {}
        _MockKawausoHandler.last_build_body = {}
        _MockKawausoHandler.inject_tracking_header = False
        _MockKawausoHandler.seen_tor_header = False
        _MockKawausoHandler.override_realm = None
        _MockKawausoHandler.forge_sig = False
        _MockKawausoHandler.tamper_release = False
        _MockKawausoHandler.strip_tee = False
        _MockKawausoHandler.tee_mode = "sev"
        _MockKawausoHandler.pow_bits_header = "10"

    def test_blake3_cross_sdk_vectors(self) -> None:
        self.assertEqual(
            blake3_hash(b"").hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        )
        in2048 = bytes(i % 251 for i in range(2048))
        self.assertEqual(
            blake3_hash(in2048).hex(),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        )

    def test_v2_attestation_digest_vectors(self) -> None:
        nonce = bytes([0x7F] * 32)
        bin_sha = bytes([0x42] * 32)
        self.assertEqual(
            attestation_signing_digest_for_realm(
                KAWAUSO_NETWORK_REALM, nonce, "0.1.0", bin_sha, True, True, True, None
            ).hex(),
            "fda3940e9e2fcd3afa77d2b3555fc2628eea2f3d40c3d68b4f6d0ee076ca2c21",
        )
        self.assertEqual(
            attestation_signing_digest_for_realm(
                KAWAUSO_NETWORK_REALM,
                nonce,
                "0.1.0",
                bin_sha,
                True,
                True,
                True,
                {
                    "kind": "amd_sev_snp",
                    "measurement_hex": "ab" * 48,
                    "quote_b64": "dGVzdC1xdW90ZQ==",
                    "report_data_hex": "cd" * 32,
                },
            ).hex(),
            "5a848367c3a51e89aaaec3d858635dfd74d53d56e77451903c1168737587559b",
        )
        self.assertEqual(
            attestation_signing_digest_for_realm(
                KAWAUSO_NETWORK_REALM,
                nonce,
                "0.1.0",
                bin_sha,
                True,
                True,
                True,
                {
                    "kind": "intel_tdx",
                    "measurement_hex": "ab" * 48,
                    "quote_b64": "dGVzdC1xdW90ZQ==",
                    "report_data_hex": "cd" * 32,
                },
            ).hex(),
            "91451797acb9be32da2eb47d69c7d2b2c9e6e55bf3250c0830406ac7e2153728",
        )
        self.assertEqual(
            attestation_signing_digest_for_realm(
                KAWAUSO_NETWORK_REALM,
                nonce,
                "0.1.0",
                bin_sha,
                True,
                True,
                True,
                {
                    "kind": "none",
                    "measurement_hex": "",
                    "quote_b64": "",
                    "report_data_hex": "",
                },
            ).hex(),
            "9fdeb039fc3428198d9387bb50f849fac0b20577433006009828213c1746fd25",
        )
        with self.assertRaises(ValueError):
            attestation_signing_digest_for_realm(
                KAWAUSO_NETWORK_REALM,
                nonce,
                "0.1.0",
                bin_sha,
                True,
                True,
                True,
                {
                    "kind": "unknown_enclave",
                    "measurement_hex": "",
                    "quote_b64": "",
                    "report_data_hex": "",
                },
            )

    def test_url_and_tor_proxy_validation(self) -> None:
        self.assertEqual(validate_base_url("https://api.kawauso.xyz/"), "https://api.kawauso.xyz")
        self.assertEqual(
            validate_base_url("http://node123456.onion:8081"),
            "http://node123456.onion:8081",
        )
        with self.assertRaises(ValueError):
            validate_base_url("file:///etc/passwd")
        with self.assertRaises(ValueError):
            validate_base_url("http://clearnet.example.com")

        self.assertEqual(
            validate_tor_socks5_proxy("socks5h://127.0.0.1:9050"),
            "socks5h://127.0.0.1:9050",
        )
        with self.assertRaises(ValueError):
            validate_tor_socks5_proxy("socks5://127.0.0.1:9050")
        with self.assertRaises(ValueError):
            KawausoClient(self.base_url, tor_socks5_proxy="socks5h://127.0.0.1:9050")

    def test_auth_quotes_pow_build_status_and_relay(self) -> None:
        client = KawausoClient(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
            tor_socks5_proxy="socks5h://127.0.0.1:9050",
            opener=urllib.request.build_opener(),
        )

        auth = client.authenticate(
            VALID_ED_PK,
            VALID_MLDSA_PK,
            lambda nonce, domain: {
                "ed25519_sig": f"ed:{domain}:{nonce}",
                "ml_dsa_sig": f"ml:{domain}:{nonce}",
            },
        )
        self.assertEqual(auth["session_token"], "kaw_session_xyz")
        self.assertFalse(_MockKawausoHandler.seen_tor_header)

        quote = client.get_quotes(
            {
                "source_chain": "ethereum",
                "source_asset": "USDC",
                "destination_chain": "monero",
                "destination_asset": "XMR",
                "amount_in": "250.00",
                "settlement_rail": "native_xmr",
                "mode": "deep_pool",
            }
        )
        self.assertEqual(quote["request_id"], "req_001")
        self.assertEqual(_MockKawausoHandler.pow_challenges_seen, 1)

        swap = client.build_swap(
            {
                "request_id": "req_001",
                "route_id": "rt_1",
                "destination_address": "8YourXmrSubaddress",
                "mode": "deep_pool",
            }
        )
        self.assertEqual(swap["swap_id"], "swp_001")

        status = client.poll_until_confirmed("swp_001", interval_secs=0.05, timeout_secs=2.0)
        self.assertEqual(status["status"], "completed")

        relay = client.relay_sidecar_webhook(
            {
                "target_url": "https://merchant.example/hook",
                "event": {"event_id": "evt_1"},
                "hmac_timestamp_unix": 1700000100,
                "hmac_signature": "deadbeef",
            }
        )
        self.assertTrue(relay["relayed"])

    def test_401_raises_api_error(self) -> None:
        client = KawausoClient(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
        )
        with self.assertRaises(KawausoApiError) as ctx:
            client.relay_sidecar_webhook(
                {
                    "target_url": "https://merchant.example/hook",
                    "event": {"event_id": "evt_2"},
                    "hmac_timestamp_unix": 1700000100,
                    "hmac_signature": "deadbeef",
                }
            )
        self.assertEqual(ctx.exception.status, 401)

    def test_webhooks_hmac_constant_time_and_replay_window(self) -> None:
        secret = "whsec_test_secret"
        now = int(time.time())
        body = '{"event_type":"payment_spendable","swap_id":"swp_001"}'
        sig = sign_webhook(now, body, secret)
        header = format_signature_header(now, sig)

        self.assertTrue(verify_webhook_signature(now, body, header, secret, now_unix=now))
        self.assertTrue(verify_webhook_signature(now, body, sig, secret, now_unix=now))
        self.assertFalse(verify_webhook_signature(now, body + "!", header, secret, now_unix=now))
        self.assertFalse(verify_webhook_signature(now + 1, body, header, secret, now_unix=now))
        self.assertFalse(verify_webhook_signature(now, body, header, "wrong_secret", now_unix=now))
        self.assertFalse(verify_webhook_signature(now, body, header, secret, now_unix=now + 301))
        self.assertTrue(
            verify_webhook_signature(now, body, header, secret, max_age_secs=None, now_unix=now + 99999)
        )
        # V2-M05: non-ASCII digits like superscript '²' must return False without raising ValueError
        self.assertFalse(verify_webhook_signature("²", body, header, secret, now_unix=now))
        self.assertFalse(verify_webhook_signature("١٢٣", body, header, secret, now_unix=now))

    def test_pow_solver(self) -> None:
        self.assertEqual(DEFAULT_POW_BITS, 16)
        self.assertEqual(parse_pow_bits_header(None), 16)
        self.assertEqual(parse_pow_bits_header("0"), 1)
        self.assertEqual(parse_pow_bits_header("99"), 24)
        solved = solve_pow_header("kawauso-pow-v1.abc", difficulty_bits=12)
        digest = hashlib.sha256(solved.encode("utf-8")).digest()
        self.assertEqual(digest[0], 0)
        self.assertEqual(digest[1] & 0xF0, 0)

    def test_verify_node_before_use_cryptographic_and_fail_closed(self) -> None:
        # V2-C09: Missing mldsa65_verifier MUST fail closed unless allow_unverified_crypto=True
        no_mldsa = verify_node_before_use(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            ed25519_verifier=_mock_ed25519_verifier,
        )
        self.assertFalse(no_mldsa.ok)
        self.assertTrue(any("ML-DSA-65 verifier unavailable" in r for r in no_mldsa.reasons))

        # V2-C08: require_tee=True without tee_signature_verifier MUST fail closed
        no_tee_sig = verify_node_before_use(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            require_tee=True,
            approved_tee_measurements=[TEE_MEASUREMENT],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
        )
        self.assertFalse(no_tee_sig.ok)
        self.assertTrue(any("TEE hardware signature verifier required" in r for r in no_tee_sig.reasons))

        # Valid SEV-SNP with pinned hash + Ed25519 + ML-DSA-65 + TEE signature verifier
        verdict = verify_node_before_use(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            require_tee=True,
            approved_tee_measurements=[TEE_MEASUREMENT],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
            tee_signature_verifier=_mock_tee_sig_verifier,
        )
        self.assertTrue(verdict.ok, verdict.reasons)
        self.assertEqual(verdict.binary_sha256, APPROVED_SHA)

        # Valid TDX passes; debug TDX & debug SEV-SNP & kind=="none" fail closed
        _MockKawausoHandler.tee_mode = "tdx"
        tdx_ok = verify_node_before_use(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            require_tee=True,
            approved_tee_measurements=[TEE_MEASUREMENT],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
            tee_signature_verifier=_mock_tee_sig_verifier,
        )
        self.assertTrue(tdx_ok.ok, tdx_ok.reasons)

        _MockKawausoHandler.tee_mode = "tdx_debug"
        tdx_dbg = verify_node_before_use(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
        )
        self.assertFalse(tdx_dbg.ok)
        self.assertTrue(any("debug" in r for r in tdx_dbg.reasons))

        _MockKawausoHandler.tee_mode = "sev_debug"
        sev_dbg = verify_node_before_use(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
        )
        self.assertFalse(sev_dbg.ok)
        self.assertTrue(any("debug" in r for r in sev_dbg.reasons))

        _MockKawausoHandler.tee_mode = "none"
        none_tee = verify_node_before_use(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
        )
        self.assertFalse(none_tee.ok)
        self.assertTrue(any("none" in r for r in none_tee.reasons))
        _MockKawausoHandler.tee_mode = "sev"

        # Forged signature rejected
        _MockKawausoHandler.forge_sig = True
        forged = verify_node_before_use(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
        )
        self.assertFalse(forged.ok)
        self.assertTrue(any("Ed25519" in r for r in forged.reasons))
        _MockKawausoHandler.forge_sig = False

        # Tampered release_version and stripped TEE rejected by v2 digest binding
        _MockKawausoHandler.tamper_release = True
        bad_ver = verify_node_before_use(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
        )
        self.assertFalse(bad_ver.ok)
        self.assertTrue(any("Ed25519" in r for r in bad_ver.reasons))
        _MockKawausoHandler.tamper_release = False

        _MockKawausoHandler.strip_tee = True
        no_tee = verify_node_before_use(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
        )
        self.assertFalse(no_tee.ok)
        self.assertTrue(any("Ed25519" in r for r in no_tee.reasons))
        _MockKawausoHandler.strip_tee = False

        # Wrong realm rejected
        _MockKawausoHandler.override_realm = "evil-testnet"
        bad_realm = verify_node_before_use(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
        )
        self.assertFalse(bad_realm.ok)
        self.assertTrue(any("network_realm" in r for r in bad_realm.reasons))
        _MockKawausoHandler.override_realm = None

        # Without cryptography or verifier, fails closed unless allow_unverified_crypto=True
        no_verifier = verify_node_before_use(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
        )
        self.assertFalse(no_verifier.ok)

        _MockKawausoHandler.inject_tracking_header = True
        tracked = verify_node_before_use(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
        )
        self.assertFalse(tracked.ok)
        self.assertIn("set-cookie", tracked.tracking_headers_detected)

    def test_quorum_and_quote_tamper_checks(self) -> None:
        quorum = verify_quorum_consensus(
            [
                ("op_a", "0xroot1"),
                ("op_b", "0xroot1"),
                ("op_evil", "0xroot2"),
            ]
        )
        self.assertTrue(quorum.ok)
        self.assertEqual(quorum.consensus, "0xroot1")
        self.assertEqual(quorum.dissenting_operators, ["op_evil"])

        # V2-M03: 2 agreeing + 3 equivocating = 5 unique operators -> must fail quorum
        equiv_fail = verify_quorum_consensus(
            [
                ("op_1", "good"),
                ("op_2", "good"),
                ("op_e1", "a"),
                ("op_e1", "b"),
                ("op_e2", "a"),
                ("op_e2", "b"),
                ("op_e3", "a"),
                ("op_e3", "b"),
            ]
        )
        self.assertFalse(equiv_fail.ok)
        self.assertEqual(equiv_fail.unique_operators, 5)

        # Untrimmed operator_id rejected
        untrimmed = verify_quorum_consensus([(" op_1 ", "good"), ("op_2", "good")])
        self.assertFalse(untrimmed.ok)

        tamper_ok = verify_quote_tamper_free(
            {
                "recipient": "0xAbCd000000000000000000000000000000000001",
                "affiliate_fee_bps": 75,
                "amount_out": "1000",
                "min_amount_out": "980",
                "expires_at_unix": 2000000000,
            },
            expected_recipient="0xabcd000000000000000000000000000000000001",
            max_fee_bps=200,
            now_unix=1700000000,
        )
        self.assertTrue(tamper_ok.ok, tamper_ok.reasons)

    def test_create_payment_cached_auto_attestation_ttl_redirects_and_units(self) -> None:
        # V2-C09: Default unpinned client works without crashing
        default_unpinned = KawausoClient(self.base_url)
        st_unpinned = default_unpinned.get_status("swp_default")
        self.assertEqual(st_unpinned["status"], "completed")
        self.assertEqual(_MockKawausoHandler.attestations_seen, 0)

        # V2-H02: HTTP 3xx redirect fails closed
        with self.assertRaises(KawausoApiError) as redir_ctx:
            default_unpinned._request("GET", "/v1/redirect")
        self.assertEqual(redir_ctx.exception.status, 302)

        # V2-C09: Explicit require_attestation=True with no approved_binary_hashes MUST fail closed
        strict_unpinned = KawausoClient(
            self.base_url,
            require_attestation=True,
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
        )
        with self.assertRaises(NodeAttestationError):
            strict_unpinned.create_payment("BTC", "XMR", "0.001", "8YourXmrSubaddress")

        # V2-C10: amount_usd rejected for volatile coins, allowed for USD stablecoins
        with self.assertRaises(ValueError):
            default_unpinned.create_payment(
                "ETH", "XMR", to_address="8YourXmrSubaddress", amount_usd=50
            )
        stable_pay = default_unpinned.create_payment(
            "base:USDC", "XMR", to_address="8YourXmrSubaddress", amount_usd=50
        )
        self.assertEqual(stable_pay["pay_coin"], "USDC")

        # Pinned client caches attestation within TTL and re-attests after TTL expiry
        client = KawausoClient(
            self.base_url,
            approved_binary_hashes=[APPROVED_SHA],
            ed25519_verifier=_mock_ed25519_verifier,
            mldsa65_verifier=_mock_mldsa65_verifier,
            attestation_cache_ttl_secs=0.05,
        )
        self.assertEqual(_MockKawausoHandler.attestations_seen, 0)

        payment = client.create_payment("BTC", "XMR", "0.00052", "8YourFreshXmrSubaddress")
        self.assertEqual(payment["swap_id"], "swp_001")
        self.assertEqual(payment["pay_coin"], "BTC")
        self.assertEqual(_MockKawausoHandler.last_quote_body["amount_in"], "0.00052")

        status = client.get_status(payment["swap_id"])
        self.assertEqual(status["status"], "completed")
        self.assertEqual(_MockKawausoHandler.attestations_seen, 1)

        time.sleep(0.06)
        self.assertIsNone(client.node_verdict)
        client.get_status(payment["swap_id"])
        self.assertEqual(_MockKawausoHandler.attestations_seen, 2)

        dev_client = KawausoClient(self.base_url, auto_verify=False)
        dev_pay = dev_client.create_payment(
            "base:USDC",
            "ZEC",
            "100",
            "u1yourunifiedzcashaddress",
            mode="deep_pool",
        )
        self.assertEqual(dev_pay["pay_coin"], "USDC")


if __name__ == "__main__":
    unittest.main()
