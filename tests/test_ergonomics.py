"""Unit tests for Python SDK plug-and-play ergonomics."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import sys
import threading
import unittest
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from kawauso import (
    CheckoutTheme,
    DEFAULT_API_URL,
    DeepPoolAcknowledgmentRequiredError,
    KAWAUSO_NETWORK_REALM,
    KawausoClient,
    MAX_WEBHOOK_BODY_BYTES,
    PaymentWebhookEvent,
    WebhookVerificationError,
    attestation_signing_digest_for_realm,
    create_checkout_link,
    decode_checkout_fragment,
    format_signature_header,
    sign_webhook,
    verify_webhook_request,
)

APPROVED_SHA = "ab" * 32
VALID_ED_PK = "11" * 32
VALID_MLDSA_PK = "22" * 1952


def _mock_sign_digest(digest: bytes) -> str:
    ed_sig = hashlib.sha512(b"erg-ed:" + digest).digest()
    ml_sig = hashlib.sha512(b"erg-ml:" + digest).digest() + bytes(3309 - 64)
    return (ed_sig + ml_sig).hex()


def _mock_ed_verify(pk: bytes, digest: bytes, sig: bytes) -> bool:
    return pk == bytes.fromhex(VALID_ED_PK) and hmac.compare_digest(
        sig, hashlib.sha512(b"erg-ed:" + digest).digest()
    )


def _mock_ml_verify(pk: bytes, digest: bytes, sig: bytes) -> bool:
    return pk == bytes.fromhex(VALID_MLDSA_PK) and hmac.compare_digest(
        sig, hashlib.sha512(b"erg-ml:" + digest).digest() + bytes(3309 - 64)
    )


class _ErgonomicsMockHandler(http.server.BaseHTTPRequestHandler):
    attestation_count = 0
    last_build_dest = ""
    last_quote_body: dict = {}
    last_build_body: dict = {}
    build_count = 0
    deep_pool_disclosure: dict | None = None
    statuses = ["completed"]
    status_idx = 0
    recovery_action: str | None = None
    recovery_note: str | None = None

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/v1/node/attestation":
            _ErgonomicsMockHandler.attestation_count += 1
            qs = urllib.parse.parse_qs(parsed.query)
            nonce = qs.get("nonce", [""])[0]
            digest = attestation_signing_digest_for_realm(
                KAWAUSO_NETWORK_REALM,
                bytes.fromhex(nonce),
                "0.1.0",
                bytes.fromhex(APPROVED_SHA),
                True,
                True,
                True,
                None,
            )
            self._send_json(
                200,
                {
                    "network_realm": KAWAUSO_NETWORK_REALM,
                    "release_version": "0.1.0",
                    "binary_sha256": APPROVED_SHA,
                    "landlock_active": True,
                    "seccomp_active": True,
                    "ram_only": True,
                    "nonce": nonce,
                    "pubkey_ed25519": VALID_ED_PK,
                    "pubkey_mldsa65": VALID_MLDSA_PK,
                    "signature_hybrid": _mock_sign_digest(digest),
                },
            )
            return

        if parsed.path.startswith("/v1/status/"):
            idx = min(
                _ErgonomicsMockHandler.status_idx,
                len(_ErgonomicsMockHandler.statuses) - 1,
            )
            st = _ErgonomicsMockHandler.statuses[idx]
            _ErgonomicsMockHandler.status_idx += 1
            payload_status: dict = {
                "tx_or_request_id": "swp_py_env_1",
                "status": st,
                "settlement_rail": "native_xmr",
                "mode": "stream",
                "confirmations": 10 if st == "completed" else idx,
                "required_confirmations": 10,
                "amount_in": "0.001",
                "updated_at_unix": 1900001000,
            }
            if _ErgonomicsMockHandler.recovery_action is not None:
                payload_status["recovery_action"] = _ErgonomicsMockHandler.recovery_action
            if _ErgonomicsMockHandler.recovery_note is not None:
                payload_status["recovery_note"] = _ErgonomicsMockHandler.recovery_note
            self._send_json(200, payload_status)
            return

        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/v1/quotes":
            _ErgonomicsMockHandler.last_quote_body = body
            quote_resp: dict = {
                "request_id": "req_py_env_1",
                "pair_class": "xmr",
                "best": {
                    "provider": "trocador",
                    "route_id": "rt_py_1",
                    "pair_class": "xmr",
                    "amount_out": "0.5",
                    "min_amount_out": "0.49",
                    "estimated_duration_secs": 120,
                    "affiliate_fee_bps": 100,
                    "positive_slippage_split_bps": 5000,
                    "requires_tor": True,
                    "custody_class": "permissionless",
                    "refund_guarantee": "pool_ragequit",
                },
                "candidates": [],
                "expires_at_unix": 1900000300,
            }
            if _ErgonomicsMockHandler.deep_pool_disclosure is not None:
                quote_resp["deep_pool_disclosure"] = _ErgonomicsMockHandler.deep_pool_disclosure
            self._send_json(200, quote_resp)
            return
        if self.path == "/v1/swap/build":
            _ErgonomicsMockHandler.build_count += 1
            _ErgonomicsMockHandler.last_build_body = body
            _ErgonomicsMockHandler.last_build_dest = body.get("destination_address", "")
            self._send_json(
                200,
                {
                    "swap_id": "swp_py_env_1",
                    "deposit_address": "bc1qpyenvdeposit",
                    "deposit_chain": "bitcoin",
                    "deposit_asset": "BTC",
                    "expected_amount_in": "0.001",
                    "min_amount_out": "0.49",
                    "expires_at_unix": 1900000900,
                },
            )
            return
        self._send_json(404, {"error": "not found"})


class TestKawausoPythonErgonomics(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ErgonomicsMockHandler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _ErgonomicsMockHandler.attestation_count = 0
        _ErgonomicsMockHandler.last_build_dest = ""
        _ErgonomicsMockHandler.last_quote_body = {}
        _ErgonomicsMockHandler.last_build_body = {}
        _ErgonomicsMockHandler.build_count = 0
        _ErgonomicsMockHandler.deep_pool_disclosure = None
        _ErgonomicsMockHandler.statuses = ["completed"]
        _ErgonomicsMockHandler.status_idx = 0
        _ErgonomicsMockHandler.recovery_action = None
        _ErgonomicsMockHandler.recovery_note = None

    def test_from_env_auto_verifies_payout_defaults_and_fails_closed(self) -> None:
        client = KawausoClient.from_env(
            env={
                "KAWAUSO_API_URL": self.base_url,
                "KAWAUSO_APPROVED_BINARY_HASHES": f" {APPROVED_SHA} , {'cd' * 32} ",
                "KAWAUSO_PAYOUT_XMR": "8PyEnvXmrSubaddress",
                "KAWAUSO_PAYOUT_ZEC": "u1PyEnvZec",
                "KAWAUSO_PAYOUT_USDC": "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
            },
            ed25519_verifier=_mock_ed_verify,
            mldsa65_verifier=_mock_ml_verify,
        )
        self.assertTrue(client.auto_verify)
        self.assertEqual(client.default_payout_address("XMR"), "8PyEnvXmrSubaddress")
        self.assertEqual(client.default_payout_address("zcash:ZEC"), "u1PyEnvZec")

        payment = client.create_payment("BTC", "XMR", amount_in="0.001")
        self.assertEqual(payment["swap_id"], "swp_py_env_1")
        self.assertEqual(_ErgonomicsMockHandler.attestation_count, 1)
        self.assertEqual(_ErgonomicsMockHandler.last_build_dest, "8PyEnvXmrSubaddress")

        # Default URL when KAWAUSO_API_URL is unset
        default_client = KawausoClient.from_env(env={})
        self.assertEqual(default_client.base_url, DEFAULT_API_URL)
        self.assertFalse(default_client.auto_verify)

        # Fail closed on invalid URL, malformed hashes, and Tor proxy without SOCKS5h opener
        with self.assertRaises(ValueError):
            KawausoClient.from_env(env={"KAWAUSO_API_URL": "http://insecure.example"})
        with self.assertRaises(ValueError):
            KawausoClient.from_env(env={"KAWAUSO_APPROVED_BINARY_HASHES": "short-bad-hash"})
        with self.assertRaises(ValueError):
            KawausoClient.from_env(env={"TOR_SOCKS5_PROXY": "socks5h://127.0.0.1:9050"})
        with self.assertRaises(ValueError):
            KawausoClient.from_env(
                env={"KAWAUSO_TOR_PROXY": "socks5://127.0.0.1:9050"},
                opener=urllib.request.build_opener(),
            )
        # Valid socks5h proxy with explicit opener succeeds
        tor_client = KawausoClient.from_env(
            env={"KAWAUSO_TOR_PROXY": "socks5h://127.0.0.1:9050"},
            opener=urllib.request.build_opener(),
        )
        self.assertEqual(tor_client.tor_socks5_proxy, "socks5h://127.0.0.1:9050")

    def test_verify_webhook_request_size_cap_headers_hmac_replay_and_dataclass(self) -> None:
        secret = "whsec_py_ergonomics"
        now = 1_750_000_000
        payload = {
            "event_id": "evt_py_1",
            "event_type": "payment_spendable",
            "swap_id": "swp_py_1",
            "settlement_rail": "native_xmr",
            "asset": "XMR",
            "amount": "1.75",
            "confirmations": 10,
            "tx_hash": "0xabcd",
            "occurred_at_unix": now,
        }
        raw = json.dumps(payload).encode("utf-8")
        sig = format_signature_header(now, sign_webhook(now, raw, secret))
        headers = {
            "x-privacypay-timestamp": str(now),
            "X-PRIVACYPAY-SIGNATURE": sig,
        }

        evt = verify_webhook_request(raw, headers, secret, 300, now_unix=now + 5)
        self.assertIsInstance(evt, PaymentWebhookEvent)
        self.assertEqual(evt.event_id, "evt_py_1")
        self.assertEqual(evt.confirmations, 10)

        # Oversize (> 2 MiB) rejected before HMAC / JSON parse
        oversized = b"a" * (MAX_WEBHOOK_BODY_BYTES + 1)
        with self.assertRaises(WebhookVerificationError) as ctx_large:
            verify_webhook_request(oversized, headers, secret, 300, now_unix=now)
        self.assertEqual(ctx_large.exception.status_code, 413)

        # Tampered signature rejected (401)
        bad_headers = {
            "X-PrivacyPay-Timestamp": str(now),
            "X-PrivacyPay-Signature": format_signature_header(now, "00" * 32),
        }
        with self.assertRaises(WebhookVerificationError) as ctx_sig:
            verify_webhook_request(raw, bad_headers, secret, 300, now_unix=now)
        self.assertEqual(ctx_sig.exception.status_code, 401)

        # Replay outside 300s rejected (401)
        with self.assertRaises(WebhookVerificationError) as ctx_replay:
            verify_webhook_request(raw, headers, secret, 300, now_unix=now + 301)
        self.assertEqual(ctx_replay.exception.status_code, 401)

        # Malformed JSON with valid HMAC rejected (400)
        bad_json = b"{broken"
        bad_json_sig = format_signature_header(now, sign_webhook(now, bad_json, secret))
        with self.assertRaises(WebhookVerificationError) as ctx_json:
            verify_webhook_request(
                bad_json,
                {"x-privacypay-timestamp": str(now), "x-privacypay-signature": bad_json_sig},
                secret,
                300,
                now_unix=now,
            )
        self.assertEqual(ctx_json.exception.status_code, 400)

    def test_wait_for_payment_on_update_and_timeout(self) -> None:
        _ErgonomicsMockHandler.statuses = ["pending", "confirming", "completed"]
        client = KawausoClient(self.base_url)
        seen: list[str] = []
        final_st = client.wait_for_payment(
            "swp_py_env_1",
            poll_interval_ms=5,
            timeout_ms=2000,
            on_update=lambda st: seen.append(st["status"]),
        )
        self.assertEqual(final_st["status"], "completed")
        self.assertEqual(seen, ["pending", "confirming", "completed"])

        _ErgonomicsMockHandler.statuses = ["pending"]
        _ErgonomicsMockHandler.status_idx = 0
        with self.assertRaises(TimeoutError):
            client.wait_for_payment("swp_slow", poll_interval_ms=10, timeout_ms=25)

    def test_create_checkout_link_and_roundtrip(self) -> None:
        now = 1_750_000_000
        xmr = create_checkout_link(
            base_url="https://pay.kawauso.cash/",
            destination="8PyXmrSubaddress",
            amount="1.25",
            receive_coin="XMR",
            mode="deep_pool",
            expires_in_secs=900,
            now_unix=now,
        )
        self.assertTrue(xmr.url.startswith("https://pay.kawauso.cash/pay#"))
        self.assertEqual(xmr.fragment["settlement_rail"], "native_xmr")
        self.assertEqual(xmr.fragment["asset"], "XMR")
        self.assertEqual(xmr.fragment["expires_at_unix"], now + 900)
        self.assertEqual(decode_checkout_fragment(xmr.url), xmr.fragment)

        zec = create_checkout_link(
            destination="u1PyZec",
            amount=25,
            receive_coin="zec",
            now_unix=now,
        )
        self.assertTrue(zec.url.startswith("/pay#"))
        self.assertEqual(zec.fragment["settlement_rail"], "universal_private")
        self.assertEqual(zec.fragment["asset"], "ZEC")
        self.assertEqual(zec.fragment["expires_at_unix"], now + 1800)

        client = KawausoClient.from_env(env={"KAWAUSO_PAYOUT_USDC": "0x55649E01B5Df198D18D95b5cc5051630cfD45564"})
        usdc = client.create_checkout_link(
            amount="99.50",
            receive_coin="USDC",
            merchant_pubkey_hybrid="pk_h",
            merchant_sig_hybrid="sig_h",
            now_unix=now,
        )
        self.assertEqual(usdc.fragment["settlement_rail"], "private_usdc")
        self.assertEqual(usdc.fragment["destination"], "0x55649E01B5Df198D18D95b5cc5051630cfD45564")
        self.assertTrue(usdc.url.startswith(f"{DEFAULT_API_URL}/pay#"))

        # Universal CheckoutTheme dataclass
        themed = create_checkout_link(
            base_url="https://kawauso.app",
            destination="8PyThemedXmr",
            amount="42.00",
            receive_coin="XMR",
            now_unix=now,
            theme=CheckoutTheme(
                title="Acme VPN Pro",
                brand="Acme Privacy",
                accent="#38a5ff",
                bg_mode="solid",
                bg_color="#0f172a",
                bg_url="https://cdn.acme.example/bg.webp",
                border_color="#2b5680",
                avatar_url="https://cdn.acme.example/logo.png",
                success_title="License Activated",
                success_subtitle="Your key is ready.",
            ),
        )
        decoded = decode_checkout_fragment(themed.url)
        self.assertEqual(decoded["t"], "Acme VPN Pro")
        self.assertEqual(decoded["bn"], "Acme Privacy")
        self.assertEqual(decoded["ac"], "#38a5ff")
        self.assertEqual(decoded["bgMode"], "solid")
        self.assertEqual(decoded["bgColor"], "#0f172a")
        self.assertEqual(decoded["bg"], "https://cdn.acme.example/bg.webp")
        self.assertEqual(decoded["borderColor"], "#2b5680")
        self.assertEqual(decoded["av"], "https://cdn.acme.example/logo.png")
        self.assertEqual(decoded["okTitle"], "License Activated")
        self.assertEqual(decoded["okSub"], "Your key is ready.")

        # Plain dict theme (snake_case or camelCase)
        themed_dict = client.create_checkout_link(
            amount="15.00",
            receive_coin="USDC",
            now_unix=now,
            theme={"title": "Dict Theme", "accent": "#7ed800", "bgMode": "custom", "bgUrl": "https://cdn.acme.example/hero.jpg"},
        )
        self.assertEqual(themed_dict.fragment["t"], "Dict Theme")
        self.assertEqual(themed_dict.fragment["ac"], "#7ed800")
        self.assertEqual(themed_dict.fragment["bgMode"], "custom")
        self.assertEqual(themed_dict.fragment["bg"], "https://cdn.acme.example/hero.jpg")

        with self.assertRaises(ValueError):
            create_checkout_link(
                destination="8PyThemedXmr",
                amount="1",
                receive_coin="XMR",
                theme={"bg_mode": "invalid"},
            )

    def test_deep_pool_disclosure_ack_and_freeze_proof_fields(self) -> None:
        disclosure = {
            "settlement_window": "1-4 hours",
            "requires_acknowledgment": True,
            "freeze_protection": "Permissionless pool ragequit returns funds to origin.",
            "summary": "Deep Pool settles in 1-4 hours with full self-custodial ragequit protection.",
        }
        _ErgonomicsMockHandler.deep_pool_disclosure = disclosure
        client = KawausoClient(self.base_url)

        with self.assertRaises(DeepPoolAcknowledgmentRequiredError) as ctx:
            client.create_payment(
                "USDC",
                "USDC",
                amount_in="100",
                to_address="0x55649E01B5Df198D18D95b5cc5051630cfD45564",
                mode="deep_pool",
            )
        self.assertEqual(ctx.exception.request_id, "req_py_env_1")
        self.assertEqual(ctx.exception.disclosure["settlement_window"], "1-4 hours")
        self.assertIn(disclosure["summary"], str(ctx.exception))
        self.assertEqual(_ErgonomicsMockHandler.build_count, 0)
        self.assertNotIn("allow_custodial_exchanges", _ErgonomicsMockHandler.last_quote_body)

        payment = client.create_payment(
            "USDC",
            "USDC",
            amount_in="100",
            to_address="0x55649E01B5Df198D18D95b5cc5051630cfD45564",
            mode="deep_pool",
            allow_custodial_exchanges=True,
            acknowledge_deep_pool=True,
        )
        self.assertEqual(_ErgonomicsMockHandler.build_count, 1)
        self.assertTrue(_ErgonomicsMockHandler.last_quote_body.get("allow_custodial_exchanges"))
        self.assertTrue(_ErgonomicsMockHandler.last_build_body.get("acknowledge_deep_pool"))
        self.assertEqual(payment["raw"]["quote"]["deep_pool_disclosure"], disclosure)
        self.assertEqual(payment["raw"]["quote"]["best"]["custody_class"], "permissionless")
        self.assertEqual(payment["raw"]["quote"]["best"]["refund_guarantee"], "pool_ragequit")

    def test_wait_and_poll_resolve_immediately_on_refunded_and_pool_rejected(self) -> None:
        client = KawausoClient(self.base_url)
        for terminal_status, action, note in (
            ("refunded", "protocol_auto_refund", "Returned automatically to refund address."),
            (
                "pool_rejected",
                "pool_ragequit",
                "Invoke permissionless ragequit to reclaim deposit to origin.",
            ),
        ):
            _ErgonomicsMockHandler.statuses = [terminal_status]
            _ErgonomicsMockHandler.status_idx = 0
            _ErgonomicsMockHandler.recovery_action = action
            _ErgonomicsMockHandler.recovery_note = note

            waited = client.wait_for_payment(
                f"swp_{terminal_status}",
                poll_interval_ms=5,
                timeout_ms=2000,
            )
            self.assertEqual(_ErgonomicsMockHandler.status_idx, 1)
            self.assertEqual(waited["status"], terminal_status)
            self.assertEqual(waited["recovery_action"], action)
            self.assertEqual(waited["recovery_note"], note)

            polled = client.poll_until_confirmed(
                f"swp_{terminal_status}",
                interval_secs=0.005,
                timeout_secs=2.0,
            )
            self.assertEqual(_ErgonomicsMockHandler.status_idx, 2)
            self.assertEqual(polled["status"], terminal_status)
            self.assertEqual(polled["recovery_action"], action)


if __name__ == "__main__":
    unittest.main()
