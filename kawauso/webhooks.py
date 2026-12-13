"""Constant-time HMAC-SHA256 webhook signing and verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Tuple, Union

BytesLike = Union[str, bytes]

DEFAULT_WEBHOOK_MAX_AGE_SECS = 300
MAX_WEBHOOK_BODY_BYTES = 2 * 1024 * 1024

_VALID_EVENT_TYPES = frozenset({"payment_detected", "payment_confirmed", "payment_spendable"})
_VALID_SETTLEMENT_RAILS = frozenset({"native_xmr", "private_usdc", "universal_private"})


class WebhookVerificationError(ValueError):
    """Raised when one-call webhook verification or event parsing fails."""

    def __init__(self, message: str, status_code: int = 401) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class PaymentWebhookEvent:
    """Strongly typed non-custodial settlement lifecycle webhook event."""

    event_id: str
    event_type: str
    swap_id: str
    settlement_rail: str
    asset: str
    amount: str
    confirmations: int
    tx_hash: str
    occurred_at_unix: int


def _to_bytes(value: BytesLike) -> bytes:
    if isinstance(value, bytes):
        return value
    return value.encode("utf-8")


def sign_webhook(timestamp: int | str, raw_body: BytesLike, secret: BytesLike) -> str:
    """Compute lowercase hex HMAC-SHA256(secret, "{timestamp}.{raw_body}")."""
    secret_bytes = _to_bytes(secret)
    if not secret_bytes:
        raise ValueError("Webhook secret must not be empty")
    ts_str = str(timestamp).strip()
    if not ts_str:
        raise ValueError("Webhook timestamp must not be empty")
    payload = ts_str.encode("utf-8") + b"." + _to_bytes(raw_body)
    return hmac.new(secret_bytes, payload, hashlib.sha256).hexdigest()


def format_signature_header(timestamp: int | str, signature_hex: str) -> str:
    """Format an X-PrivacyPay-Signature header as t=<ts>,v1=<hex>."""
    return f"t={timestamp},v1={signature_hex.strip().lower()}"


def parse_signature_header(signature_header: str) -> Tuple[str | None, str]:
    """Extract optional timestamp and v1 hex signature from a header or raw hex string."""
    header = signature_header.strip()
    if "v1=" not in header:
        return None, header.lower()

    parsed_ts: str | None = None
    v1_sig: str = ""
    for part in header.split(","):
        item = part.strip()
        if item.startswith("t="):
            parsed_ts = item[2:].strip()
        elif item.startswith("v1="):
            v1_sig = item[3:].strip().lower()
    return parsed_ts, v1_sig


def verify_webhook_signature(
    timestamp: int | str,
    raw_body: BytesLike,
    signature_header: str,
    secret: BytesLike,
    *,
    max_age_secs: Optional[int] = DEFAULT_WEBHOOK_MAX_AGE_SECS,
    now_unix: Optional[int] = None,
) -> bool:
    """Verify X-PrivacyPay-Signature in constant time with a default 300-second replay window.

    Accepts either raw lowercase/uppercase hex or a structured `t=<ts>,v1=<hex>` header.
    If `t=` is present in the header, it must match `timestamp`.
    Pass `max_age_secs=None` or `max_age_secs=0` to disable freshness checks for historical fixtures.
    """
    secret_bytes = _to_bytes(secret)
    if not secret_bytes or not signature_header:
        return False

    ts_str = str(timestamp).strip()
    if not ts_str or not (ts_str.isascii() and ts_str.isdigit()):
        return False
    try:
        ts_int = int(ts_str)
    except ValueError:
        return False
    if ts_int <= 0:
        return False

    header_ts, cleaned_sig = parse_signature_header(signature_header)
    if header_ts is not None and header_ts != ts_str:
        return False
    if not cleaned_sig:
        return False

    if max_age_secs is not None and max_age_secs > 0:
        current = int(time.time()) if now_unix is None else now_unix
        if abs(current - ts_int) > max_age_secs:
            return False

    expected = sign_webhook(ts_str, raw_body, secret_bytes)
    return hmac.compare_digest(expected, cleaned_sig)


def _extract_header_ci(headers: Mapping[str, Any], target: str) -> Optional[str]:
    lower = target.lower()
    found: Optional[str] = None
    for key, val in headers.items():
        if not isinstance(key, str) or key.lower() != lower:
            continue
        if found is not None:
            return None
        if isinstance(val, (list, tuple)):
            if len(val) != 1 or not isinstance(val[0], str):
                return None
            candidate = val[0].strip()
        elif isinstance(val, str):
            candidate = val.strip()
        else:
            return None
        if candidate:
            found = candidate
    return found


def _require_non_empty_str(payload: Mapping[str, Any], field: str, *, allow_empty: bool = False) -> str:
    val = payload.get(field)
    if not isinstance(val, str) or (not allow_empty and not val.strip()):
        raise WebhookVerificationError(
            f"Webhook event field '{field}' must be a {'' if allow_empty else 'non-empty '}string",
            status_code=400,
        )
    return val


def _require_non_neg_int(payload: Mapping[str, Any], field: str) -> int:
    val = payload.get(field)
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise WebhookVerificationError(
            f"Webhook event field '{field}' must be a non-negative integer",
            status_code=400,
        )
    return val


def verify_webhook_request(
    raw_body: BytesLike,
    headers: Mapping[str, Any],
    secret: BytesLike,
    max_age_secs: int = DEFAULT_WEBHOOK_MAX_AGE_SECS,
    *,
    now_unix: Optional[int] = None,
) -> PaymentWebhookEvent:
    """Enforce 2 MiB cap, verify HMAC-SHA256 + replay window, and parse PaymentWebhookEvent."""
    raw_bytes = _to_bytes(raw_body)
    if len(raw_bytes) > MAX_WEBHOOK_BODY_BYTES:
        raise WebhookVerificationError(
            f"Webhook payload exceeds maximum size of {MAX_WEBHOOK_BODY_BYTES} bytes",
            status_code=413,
        )

    timestamp = _extract_header_ci(headers, "X-PrivacyPay-Timestamp")
    signature = _extract_header_ci(headers, "X-PrivacyPay-Signature")
    if not timestamp or not signature:
        raise WebhookVerificationError(
            "Missing X-PrivacyPay-Timestamp or X-PrivacyPay-Signature header",
            status_code=401,
        )

    if not verify_webhook_signature(
        timestamp,
        raw_bytes,
        signature,
        secret,
        max_age_secs=max_age_secs,
        now_unix=now_unix,
    ):
        raise WebhookVerificationError(
            "Invalid webhook signature or timestamp outside replay window",
            status_code=401,
        )

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WebhookVerificationError("Malformed webhook JSON payload", status_code=400) from exc

    if not isinstance(parsed, Mapping):
        raise WebhookVerificationError("Webhook payload must be a JSON object", status_code=400)

    event_id = _require_non_empty_str(parsed, "event_id")
    event_type = _require_non_empty_str(parsed, "event_type")
    if event_type not in _VALID_EVENT_TYPES:
        raise WebhookVerificationError(f"Unsupported webhook event_type: {event_type}", status_code=400)
    swap_id = _require_non_empty_str(parsed, "swap_id")
    settlement_rail = _require_non_empty_str(parsed, "settlement_rail")
    if settlement_rail not in _VALID_SETTLEMENT_RAILS:
        raise WebhookVerificationError(
            f"Unsupported webhook settlement_rail: {settlement_rail}", status_code=400
        )
    asset = _require_non_empty_str(parsed, "asset")
    amount = _require_non_empty_str(parsed, "amount")
    confirmations = _require_non_neg_int(parsed, "confirmations")
    tx_hash = _require_non_empty_str(parsed, "tx_hash", allow_empty=True)
    occurred_at_unix = _require_non_neg_int(parsed, "occurred_at_unix")

    return PaymentWebhookEvent(
        event_id=event_id,
        event_type=event_type,
        swap_id=swap_id,
        settlement_rail=settlement_rail,
        asset=asset,
        amount=amount,
        confirmations=confirmations,
        tx_hash=tx_hash,
        occurred_at_unix=occurred_at_unix,
    )
