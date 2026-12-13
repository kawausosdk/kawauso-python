"""Zero-dependency HTTP client for the Kawauso API."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Tuple

from .blake3 import KAWAUSO_NETWORK_REALM
from .integrity import (
    MAX_RESPONSE_BYTES,
    NodeIntegrityVerdict,
    SignatureVerifier,
    TeeSignatureVerifier,
    build_no_redirect_opener,
    read_bounded_response,
    validate_base_url,
    validate_tor_socks5_proxy,
    verify_node_before_use,
)

DEFAULT_API_URL = "https://api.kawauso.cash"
DEFAULT_POW_BITS = 16
DEFAULT_ATTESTATION_CACHE_TTL_SECS = 1800.0
DEFAULT_WAIT_POLL_INTERVAL_MS = 3000
DEFAULT_WAIT_TIMEOUT_MS = 1_800_000
DEFAULT_CHECKOUT_EXPIRES_IN_SECS = 1800
_USD_STABLECOINS = frozenset({"USDC", "USDT", "DAI", "PYUSD", "USDE"})
_CHECKOUT_RECEIVE_COINS = frozenset({"XMR", "ZEC", "USDC"})
_CHECKOUT_BG_MODES = frozenset({"scenic", "solid", "custom"})
TERMINAL_SWAP_STATUSES = frozenset(
    {"completed", "failed", "expired", "refunded", "pool_rejected"}
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_DEFAULT_COIN_CHAINS: Dict[str, str] = {
    "BTC": "bitcoin",
    "XMR": "monero",
    "ZEC": "zcash",
    "ETH": "ethereum",
    "SOL": "solana",
    "USDC": "ethereum",
    "USDT": "ethereum",
    "LTC": "litecoin",
    "BCH": "bitcoincash",
    "DOGE": "dogecoin",
    "BNB": "bsc",
    "POL": "polygon",
    "MATIC": "polygon",
    "AVAX": "avalanche",
    "TRX": "tron",
    "ARB": "arbitrum",
    "OP": "optimism",
}
_POS_DEC_RE = re.compile(r"^\d+(\.\d+)?$")


class KawausoApiError(RuntimeError):
    """Raised when the Kawauso API returns a non-2xx HTTP status."""

    def __init__(self, status: int, body: str) -> None:
        super().__init__(f"Kawauso API {status}: {body}")
        self.status = status
        self.body = body


class NodeAttestationError(RuntimeError):
    """Raised when automatic node integrity attestation fails."""

    def __init__(self, verdict: NodeIntegrityVerdict) -> None:
        reasons = "; ".join(verdict.reasons) or "unknown attestation failure"
        super().__init__(f"Node attestation failed for {verdict.base_url}: {reasons}")
        self.verdict = verdict


class DeepPoolAcknowledgmentRequiredError(RuntimeError):
    """Raised when Deep Pool mode requires explicit settlement-window acknowledgment."""

    def __init__(self, disclosure: Mapping[str, Any], request_id: str = "") -> None:
        summary = str(
            disclosure.get("summary")
            or disclosure.get("settlement_window")
            or "Deep Pool settlement window acknowledgment is required."
        )
        super().__init__(
            "Deep Pool settlement acknowledgment required "
            f"(set acknowledge_deep_pool=True to proceed): {summary}"
        )
        self.disclosure = dict(disclosure)
        self.request_id = request_id


def _resolve_coin_spec(coin: str, chain_override: Optional[str] = None) -> Tuple[str, str]:
    raw = coin.strip()
    if not raw:
        raise ValueError("coin ticker must not be empty")
    chain = chain_override.strip().lower() if chain_override and chain_override.strip() else ""
    if ":" in raw:
        parsed_chain, parsed_asset = raw.split(":", 1)
        parsed_chain = parsed_chain.strip().lower()
        asset = parsed_asset.strip().upper()
        if not parsed_chain or not asset:
            raise ValueError(f"invalid coin specifier: {coin}")
        chain = chain or parsed_chain
    else:
        asset = raw.upper()
        chain = chain or _DEFAULT_COIN_CHAINS.get(asset, asset.lower())
    return chain, asset


def _infer_settlement_rail(receive_asset: str) -> str:
    upper = receive_asset.strip().upper()
    if upper == "XMR":
        return "native_xmr"
    if upper == "USDC":
        return "private_usdc"
    return "universal_private"


def _format_positive_amount(amount: float | int | str, field_name: str = "amount_in") -> str:
    if isinstance(amount, bool):
        raise ValueError(f"{field_name} must be a positive finite number")
    if isinstance(amount, str):
        trimmed = amount.strip()
        num = float(trimmed)
        if not math.isfinite(num) or num <= 0:
            raise ValueError(f"{field_name} must be a positive finite number")
        if _POS_DEC_RE.match(trimmed):
            return trimmed
        return f"{num:.8f}".rstrip("0").rstrip(".")
    num = float(amount)
    if not math.isfinite(num) or num <= 0:
        raise ValueError(f"{field_name} must be a positive finite number")
    text = str(amount)
    if "e" not in text.lower():
        return text
    return f"{num:.8f}".rstrip("0").rstrip(".")


def _resolve_payment_amount_in(
    amount_in: Optional[float | int | str],
    amount_usd: Optional[float | int | str],
    src_asset: str,
) -> str:
    if amount_in is not None and amount_usd is not None:
        raise ValueError("Provide either amount_in or deprecated amount_usd, not both")
    if amount_in is not None:
        return _format_positive_amount(amount_in, "amount_in")
    if amount_usd is not None:
        if src_asset.strip().upper() not in _USD_STABLECOINS:
            raise ValueError(
                f"amount_usd is only allowed for USD stablecoins (USDC, USDT, DAI, PYUSD, USDE); "
                f"pass amount_in in source-asset units for {src_asset}"
            )
        return _format_positive_amount(amount_usd, "amount_usd")
    raise ValueError("amount_in must be provided in source-asset units")


def parse_pow_bits_header(raw: Optional[str], default_bits: int = DEFAULT_POW_BITS) -> int:
    """Parse X-Kawauso-Pow-Bits header clamped to 1..=24 (default 16)."""
    if not raw:
        return default_bits
    trimmed = raw.strip()
    if not (trimmed.isascii() and trimmed.isdigit()):
        return default_bits
    parsed = int(trimmed)
    return max(1, min(24, parsed))


def _is_positive_decimal(raw: Any) -> bool:
    if not isinstance(raw, str):
        return False
    trimmed = raw.strip()
    if not _POS_DEC_RE.match(trimmed):
        return False
    return float(trimmed) > 0


def solve_pow_header(
    challenge: str, difficulty_bits: int = DEFAULT_POW_BITS, max_iters: int = 5_000_000
) -> str:
    """Solve an X-Kawauso-Pow-Challenge with `difficulty_bits` leading zero bits in SHA-256."""
    if difficulty_bits < 0 or difficulty_bits > 256:
        raise ValueError("difficulty_bits must be between 0 and 256")
    full_bytes = difficulty_bits // 8
    rem_bits = difficulty_bits % 8
    rem_mask = (0xFF << (8 - rem_bits)) & 0xFF if rem_bits else 0

    for nonce in range(max_iters):
        candidate = f"{challenge}:{nonce}"
        digest = hashlib.sha256(candidate.encode("utf-8")).digest()
        if any(digest[i] != 0 for i in range(full_bytes)):
            continue
        if rem_bits == 0 or (digest[full_bytes] & rem_mask) == 0:
            return candidate
    raise RuntimeError("PoW budget exhausted")


@dataclass(frozen=True)
class CheckoutTheme:
    """Universal checkout page visual theme serialized into `/pay#<b64u>` fragments."""

    title: Optional[str] = None
    brand: Optional[str] = None
    accent: Optional[str] = None
    bg_mode: Optional[str] = None
    bg_color: Optional[str] = None
    bg_url: Optional[str] = None
    border_color: Optional[str] = None
    avatar_url: Optional[str] = None
    success_title: Optional[str] = None
    success_subtitle: Optional[str] = None


@dataclass(frozen=True)
class CheckoutLink:
    """Result returned by create_checkout_link()."""

    url: str
    fragment: Dict[str, Any]


def _apply_checkout_theme(
    fragment: Dict[str, Any],
    theme: Optional[CheckoutTheme | Mapping[str, Any]],
) -> None:
    if theme is None:
        return
    if isinstance(theme, CheckoutTheme):
        raw: Mapping[str, Any] = {
            "title": theme.title,
            "brand": theme.brand,
            "accent": theme.accent,
            "bg_mode": theme.bg_mode,
            "bg_color": theme.bg_color,
            "bg_url": theme.bg_url,
            "border_color": theme.border_color,
            "avatar_url": theme.avatar_url,
            "success_title": theme.success_title,
            "success_subtitle": theme.success_subtitle,
        }
    elif isinstance(theme, Mapping):
        raw = theme
    else:
        raise TypeError("theme must be a CheckoutTheme or mapping")

    def _read(*keys: str) -> Optional[str]:
        for key in keys:
            val = raw.get(key)
            if isinstance(val, str):
                trimmed = val.strip()
                if trimmed:
                    return trimmed
        return None

    field_map = (
        ("t", ("title",)),
        ("bn", ("brand",)),
        ("ac", ("accent",)),
        ("bgColor", ("bg_color", "bgColor")),
        ("bg", ("bg_url", "bgUrl")),
        ("borderColor", ("border_color", "borderColor")),
        ("av", ("avatar_url", "avatarUrl")),
        ("okTitle", ("success_title", "successTitle")),
        ("okSub", ("success_subtitle", "successSubtitle")),
    )
    for frag_key, src_keys in field_map:
        val = _read(*src_keys)
        if val is not None:
            fragment[frag_key] = val

    bg_mode = _read("bg_mode", "bgMode")
    if bg_mode is not None:
        if bg_mode not in _CHECKOUT_BG_MODES:
            raise ValueError(
                f"Unsupported theme bg_mode: {bg_mode!r} (expected scenic, solid, or custom)"
            )
        fragment["bgMode"] = bg_mode


def _parse_approved_binary_hashes_env(raw: Optional[str]) -> Optional[list[str]]:
    if raw is None or not raw.strip():
        return None
    hashes: list[str] = []
    for part in raw.split(","):
        trimmed = part.strip()
        if not trimmed:
            continue
        clean = trimmed.lower()
        if clean.startswith("0x"):
            clean = clean[2:]
        if not _SHA256_HEX_RE.match(clean):
            raise ValueError(
                f"Invalid SHA-256 hash in KAWAUSO_APPROVED_BINARY_HASHES: expected 64 hex chars, got {trimmed!r}"
            )
        hashes.append(clean)
    if not hashes:
        raise ValueError(
            "KAWAUSO_APPROVED_BINARY_HASHES was set but contained no valid SHA-256 hashes"
        )
    return hashes


def _normalize_payout_addresses(
    raw: Optional[Mapping[str, str]],
) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not raw:
        return out
    for key, val in raw.items():
        coin = str(key).strip().upper()
        addr = str(val).strip()
        if coin and addr:
            out[coin] = addr
    return out


def create_checkout_link(
    *,
    destination: str,
    amount: float | int | str,
    receive_coin: str,
    base_url: str = "",
    mode: str = "stream",
    expires_in_secs: int = DEFAULT_CHECKOUT_EXPIRES_IN_SECS,
    encrypted_order_ref: str = "",
    merchant_pubkey_hybrid: str = "",
    merchant_sig_hybrid: str = "",
    now_unix: Optional[int] = None,
    theme: Optional[CheckoutTheme | Mapping[str, Any]] = None,
) -> CheckoutLink:
    """Generate a blind `/pay#<b64u>` checkout URL in one call."""
    dest = destination.strip()
    if not dest:
        raise ValueError("destination must not be empty")
    asset = receive_coin.strip().upper()
    if asset not in _CHECKOUT_RECEIVE_COINS:
        raise ValueError(
            f"Unsupported checkout receive_coin: {receive_coin!r} (expected XMR, ZEC, or USDC)"
        )
    formatted_amount = _format_positive_amount(amount, "amount")
    clean_mode = mode.strip() or "stream"
    if clean_mode not in ("stream", "deep_pool"):
        raise ValueError(f"unsupported mode: {clean_mode}")
    if isinstance(expires_in_secs, bool) or not isinstance(expires_in_secs, int) or expires_in_secs <= 0:
        raise ValueError("expires_in_secs must be a positive integer")
    now = int(time.time()) if now_unix is None else int(now_unix)
    fragment: Dict[str, Any] = {
        "destination": dest,
        "amount": formatted_amount,
        "settlement_rail": _infer_settlement_rail(asset),
        "asset": asset,
        "encrypted_order_ref": encrypted_order_ref,
        "merchant_pubkey_hybrid": merchant_pubkey_hybrid,
        "merchant_sig_hybrid": merchant_sig_hybrid,
        "mode": clean_mode,
        "expires_at_unix": now + expires_in_secs,
    }
    _apply_checkout_theme(fragment, theme)
    encoded_json = json.dumps(fragment, separators=(",", ":")).encode("utf-8")
    b64u = base64.urlsafe_b64encode(encoded_json).decode("ascii").rstrip("=")
    if base_url.strip():
        clean_base = validate_base_url(base_url, allow_loopback=True)
        prefix = f"{clean_base}/pay"
    else:
        prefix = "/pay"
    return CheckoutLink(url=f"{prefix}#{b64u}", fragment=fragment)


def decode_checkout_fragment(url_or_hash: str) -> Dict[str, Any]:
    """Decode a `/pay#<b64u>` URL or raw base64url fragment back into a dict."""
    raw = url_or_hash.rsplit("#", 1)[-1].strip()
    if not raw:
        raise ValueError("Checkout fragment must not be empty")
    padding = "=" * ((4 - len(raw) % 4) % 4)
    decoded = base64.urlsafe_b64decode(raw + padding).decode("utf-8")
    parsed = json.loads(decoded)
    if not isinstance(parsed, dict):
        raise ValueError("Checkout fragment payload must be a JSON object")
    return parsed


class KawausoClient:
    """Synchronous stdlib client matching @kawauso/sdk and crates/api endpoints."""

    def __init__(
        self,
        base_url: str,
        *,
        session_token: Optional[str] = None,
        tor_socks5_proxy: Optional[str] = None,
        timeout_secs: float = 30.0,
        opener: Optional[urllib.request.OpenerDirector] = None,
        auto_verify: Optional[bool] = None,
        require_attestation: bool = False,
        approved_binary_hashes: Optional[Iterable[str]] = None,
        allow_unpinned_binary_hash: bool = False,
        expected_realm: str = KAWAUSO_NETWORK_REALM,
        require_tee: bool = False,
        approved_tee_measurements: Optional[Iterable[str]] = None,
        tee_signature_verifier: Optional[TeeSignatureVerifier] = None,
        attestation_cache_ttl_secs: float = DEFAULT_ATTESTATION_CACHE_TTL_SECS,
        require_no_store_cache_control: bool = True,
        ed25519_verifier: Optional[SignatureVerifier] = None,
        mldsa65_verifier: Optional[SignatureVerifier] = None,
        allow_unverified_crypto: bool = False,
        default_payout_addresses: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.base_url = validate_base_url(base_url, allow_loopback=True)
        self.session_token = session_token
        self.tor_socks5_proxy: Optional[str] = None
        if tor_socks5_proxy is not None and tor_socks5_proxy.strip():
            self.tor_socks5_proxy = validate_tor_socks5_proxy(tor_socks5_proxy)
            if opener is None:
                raise ValueError(
                    "tor_socks5_proxy requires a SOCKS5h-capable opener "
                    "(stdlib urllib cannot route over socks5h://; refusing clearnet fallback)"
                )
        self.timeout_secs = timeout_secs
        self._opener = opener or build_no_redirect_opener()
        self._approved_binary_hashes = (
            list(approved_binary_hashes) if approved_binary_hashes is not None else None
        )
        self._allow_unpinned_binary_hash = allow_unpinned_binary_hash
        self._expected_realm = expected_realm.strip() or KAWAUSO_NETWORK_REALM
        self._require_tee = require_tee
        self._approved_tee_measurements = (
            list(approved_tee_measurements) if approved_tee_measurements is not None else None
        )
        self._tee_signature_verifier = tee_signature_verifier
        self._attestation_cache_ttl_secs = (
            attestation_cache_ttl_secs
            if math.isfinite(attestation_cache_ttl_secs) and attestation_cache_ttl_secs > 0
            else DEFAULT_ATTESTATION_CACHE_TTL_SECS
        )
        has_pinned = bool(self._approved_binary_hashes) or bool(self._approved_tee_measurements)
        if require_attestation:
            self.auto_verify = True
        elif auto_verify is None:
            self.auto_verify = has_pinned or require_tee
        else:
            self.auto_verify = auto_verify
        self._require_no_store_cache_control = require_no_store_cache_control
        self._ed25519_verifier = ed25519_verifier
        self._mldsa65_verifier = mldsa65_verifier
        self._allow_unverified_crypto = allow_unverified_crypto
        self._verify_lock = threading.Lock()
        self._verified_verdict: Optional[NodeIntegrityVerdict] = None
        self._verified_expires_at: float = 0.0
        self._default_payout_addresses = _normalize_payout_addresses(default_payout_addresses)

    @classmethod
    def from_env(
        cls,
        *,
        env: Optional[Mapping[str, str]] = None,
        **overrides: Any,
    ) -> KawausoClient:
        """Zero-config constructor reading standard KAWAUSO_* / TOR_SOCKS5_PROXY env vars."""
        source: Mapping[str, str] = os.environ if env is None else env
        raw_url = (source.get("KAWAUSO_API_URL") or "").strip()
        base_url = overrides.pop("base_url", None) or raw_url or DEFAULT_API_URL

        env_proxy = (source.get("TOR_SOCKS5_PROXY") or "").strip() or (
            source.get("KAWAUSO_TOR_PROXY") or ""
        ).strip()
        tor_socks5_proxy = overrides.pop("tor_socks5_proxy", None)
        if tor_socks5_proxy is None and env_proxy:
            tor_socks5_proxy = env_proxy

        env_hashes = _parse_approved_binary_hashes_env(source.get("KAWAUSO_APPROVED_BINARY_HASHES"))
        approved_binary_hashes = overrides.pop("approved_binary_hashes", None)
        if approved_binary_hashes is None:
            approved_binary_hashes = env_hashes

        env_payouts: Dict[str, str] = {}
        for coin, key in (
            ("XMR", "KAWAUSO_PAYOUT_XMR"),
            ("ZEC", "KAWAUSO_PAYOUT_ZEC"),
            ("USDC", "KAWAUSO_PAYOUT_USDC"),
        ):
            val = (source.get(key) or "").strip()
            if val:
                env_payouts[coin] = val
        override_payouts = _normalize_payout_addresses(overrides.pop("default_payout_addresses", None))
        env_payouts.update(override_payouts)

        return cls(
            base_url,
            tor_socks5_proxy=tor_socks5_proxy,
            approved_binary_hashes=approved_binary_hashes,
            default_payout_addresses=env_payouts,
            **overrides,
        )

    def default_payout_address(self, coin: str) -> Optional[str]:
        """Return the configured default payout address for `coin` (e.g. XMR, zcash:ZEC)."""
        _, asset = _resolve_coin_spec(coin)
        return self._default_payout_addresses.get(asset)

    @property
    def node_verdict(self) -> Optional[NodeIntegrityVerdict]:
        """Cached node attestation verdict if present and within TTL."""
        if self._verified_verdict is None or time.monotonic() >= self._verified_expires_at:
            return None
        return self._verified_verdict

    def ensure_node_verified(self) -> Optional[NodeIntegrityVerdict]:
        """Lazily verify GET /v1/node/attestation and cache the result for attestation_cache_ttl_secs."""
        if not self.auto_verify:
            return None
        if self._verified_verdict is not None and time.monotonic() < self._verified_expires_at:
            return self._verified_verdict
        with self._verify_lock:
            if self._verified_verdict is not None and time.monotonic() < self._verified_expires_at:
                return self._verified_verdict
            verdict = verify_node_before_use(
                self.base_url,
                approved_binary_hashes=self._approved_binary_hashes,
                allow_unpinned_binary_hash=self._allow_unpinned_binary_hash,
                expected_realm=self._expected_realm,
                require_tee=self._require_tee,
                approved_tee_measurements=self._approved_tee_measurements,
                require_no_store_cache_control=self._require_no_store_cache_control,
                ed25519_verifier=self._ed25519_verifier,
                mldsa65_verifier=self._mldsa65_verifier,
                tee_signature_verifier=self._tee_signature_verifier,
                allow_unverified_crypto=self._allow_unverified_crypto,
                timeout_secs=min(self.timeout_secs, 8.0),
                opener=self._opener,
            )
            if not verdict.ok:
                raise NodeAttestationError(verdict)
            self._verified_verdict = verdict
            self._verified_expires_at = time.monotonic() + self._attestation_cache_ttl_secs
            return verdict

    def _build_headers(self, pow_header: Optional[str] = None) -> Dict[str, str]:
        headers: Dict[str, str] = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self.session_token:
            headers["Authorization"] = f"Bearer {self.session_token}"
        if pow_header:
            headers["X-Kawauso-Pow"] = pow_header
        return headers

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Mapping[str, Any]] = None,
        *,
        pow_header: Optional[str] = None,
        attempt: int = 0,
    ) -> Any:
        if attempt == 0:
            self.ensure_node_verified()
        url = f"{self.base_url}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            headers=self._build_headers(pow_header),
            method=method,
        )
        try:
            with self._opener.open(req, timeout=self.timeout_secs) as resp:
                if 300 <= getattr(resp, "status", 200) < 400:
                    raise KawausoApiError(resp.status, "HTTP redirects are disabled")
                raw = read_bounded_response(resp, MAX_RESPONSE_BYTES).decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as err:
            try:
                body_text = read_bounded_response(err, MAX_RESPONSE_BYTES).decode(
                    "utf-8", errors="replace"
                )
                headers = err.headers
                code = err.code
            finally:
                err.close()
            if code == 429 and attempt < 2:
                challenge = headers.get("x-kawauso-pow-challenge") if headers else None
                if challenge:
                    bits = parse_pow_bits_header(
                        headers.get("x-kawauso-pow-bits") if headers else None
                    )
                    solved = solve_pow_header(challenge, bits)
                    return self._request(
                        method, path, payload, pow_header=solved, attempt=attempt + 1
                    )
                retry_after_raw = headers.get("retry-after", "1") if headers else "1"
                try:
                    delay = min(max(float(retry_after_raw), 0.0), 10.0)
                except ValueError:
                    delay = 1.0
                time.sleep(delay)
                return self._request(method, path, payload, attempt=attempt + 1)
            raise KawausoApiError(code, body_text) from err

    def request_auth_challenge(
        self, ed25519_pubkey: str, ml_dsa_pubkey: str
    ) -> Dict[str, Any]:
        """POST /v1/auth/challenge to obtain a single-use hybrid auth nonce."""
        return self._request(
            "POST",
            "/v1/auth/challenge",
            {"ed25519_pubkey": ed25519_pubkey, "ml_dsa_pubkey": ml_dsa_pubkey},
        )

    def verify_auth(
        self,
        *,
        nonce: str,
        ed25519_pubkey: str,
        ml_dsa_pubkey: str,
        ed25519_sig: str,
        ml_dsa_sig: str,
    ) -> Dict[str, Any]:
        """POST /v1/auth/verify and store the returned ephemeral session_token."""
        verified = self._request(
            "POST",
            "/v1/auth/verify",
            {
                "nonce": nonce,
                "ed25519_pubkey": ed25519_pubkey,
                "ml_dsa_pubkey": ml_dsa_pubkey,
                "ed25519_sig": ed25519_sig,
                "ml_dsa_sig": ml_dsa_sig,
            },
        )
        token = verified.get("session_token")
        if isinstance(token, str) and token:
            self.session_token = token
        return verified

    def authenticate(
        self,
        ed25519_pubkey: str,
        ml_dsa_pubkey: str,
        sign_fn: Callable[[str, str], Mapping[str, str] | Tuple[str, str]],
    ) -> Dict[str, Any]:
        """Run full POST /v1/auth/challenge -> sign_fn(nonce, domain) -> POST /v1/auth/verify."""
        challenge = self.request_auth_challenge(ed25519_pubkey, ml_dsa_pubkey)
        sigs = sign_fn(challenge["nonce"], challenge["challenge_domain"])
        if isinstance(sigs, tuple):
            ed_sig, ml_sig = sigs
        else:
            ed_sig = sigs["ed25519_sig"]
            ml_sig = sigs["ml_dsa_sig"]
        return self.verify_auth(
            nonce=challenge["nonce"],
            ed25519_pubkey=ed25519_pubkey,
            ml_dsa_pubkey=ml_dsa_pubkey,
            ed25519_sig=ed_sig,
            ml_dsa_sig=ml_sig,
        )

    def get_quotes(self, req: Mapping[str, Any]) -> Dict[str, Any]:
        """POST /v1/quotes to query ranked non-custodial swap routes."""
        return self._request("POST", "/v1/quotes", req)

    def build_swap(self, req: Mapping[str, Any]) -> Dict[str, Any]:
        """POST /v1/swap/build to consume a request_id and obtain deposit instructions."""
        return self._request("POST", "/v1/swap/build", req)

    def create_payment(
        self,
        pay_coin: str,
        receive_coin: str,
        amount_in: Optional[float | int | str] = None,
        to_address: str = "",
        mode: str = "stream",
        *,
        amount_usd: Optional[float | int | str] = None,
        pay_chain: Optional[str] = None,
        receive_chain: Optional[str] = None,
        refund_address: Optional[str] = None,
        stealth_meta_address: Optional[str] = None,
        slippage_bps: Optional[int] = None,
        privacy_pool: Optional[str] = None,
        max_fee_bps: int = 500,
        allow_custodial_exchanges: bool = False,
        acknowledge_deep_pool: bool = False,
    ) -> Dict[str, Any]:
        """One-call helper: auto-verifies node, quotes best route, checks fee caps, and builds swap."""
        if mode not in ("stream", "deep_pool"):
            raise ValueError(f"unsupported mode: {mode}")
        if max_fee_bps < 0:
            raise ValueError("max_fee_bps must be non-negative")

        src_chain, src_asset = _resolve_coin_spec(pay_coin, pay_chain)
        dst_chain, dst_asset = _resolve_coin_spec(receive_coin, receive_chain)
        dest = to_address.strip() or self._default_payout_addresses.get(dst_asset, "")
        if not dest:
            raise ValueError("to_address must not be empty")

        quote_req: Dict[str, Any] = {
            "source_chain": src_chain,
            "source_asset": src_asset,
            "destination_chain": dst_chain,
            "destination_asset": dst_asset,
            "amount_in": _resolve_payment_amount_in(amount_in, amount_usd, src_asset),
            "settlement_rail": _infer_settlement_rail(dst_asset),
            "mode": mode,
        }
        if slippage_bps is not None:
            quote_req["slippage_bps"] = slippage_bps
        if privacy_pool is not None:
            quote_req["privacy_pool"] = privacy_pool
        if allow_custodial_exchanges:
            quote_req["allow_custodial_exchanges"] = True

        quote = self.get_quotes(quote_req)
        disclosure = quote.get("deep_pool_disclosure")
        if (
            mode == "deep_pool"
            and not acknowledge_deep_pool
            and isinstance(disclosure, Mapping)
            and disclosure.get("requires_acknowledgment", True) is not False
        ):
            raise DeepPoolAcknowledgmentRequiredError(
                disclosure, str(quote.get("request_id", ""))
            )
        best = quote.get("best")
        if not best:
            candidates = quote.get("candidates") or []
            best = candidates[0] if candidates else None
        if not isinstance(best, Mapping):
            raise RuntimeError("No eligible swap routes returned")

        aff_fee = best.get("affiliate_fee_bps", 0)
        proto_fee = best.get("pool_protocol_fee_bps") or 0
        total_fee = aff_fee + proto_fee
        if total_fee > max_fee_bps:
            raise RuntimeError(
                f"Quote total fee ({total_fee} bps) exceeds max_fee_bps ({max_fee_bps})"
            )
        if not _is_positive_decimal(best.get("min_amount_out")):
            raise RuntimeError("Quote min_amount_out must be positive")

        build_req: Dict[str, Any] = {
            "request_id": quote["request_id"],
            "route_id": best["route_id"],
            "destination_address": dest,
            "mode": mode,
        }
        if refund_address is not None:
            build_req["refund_address"] = refund_address
        if stealth_meta_address is not None:
            build_req["stealth_meta_address"] = stealth_meta_address
        if privacy_pool is not None:
            build_req["privacy_pool"] = privacy_pool
        if acknowledge_deep_pool:
            build_req["acknowledge_deep_pool"] = True

        swap = self.build_swap(build_req)
        return {
            "swap_id": swap["swap_id"],
            "deposit_address": swap["deposit_address"],
            "pay_coin": src_asset,
            "expected_amount_in": swap["expected_amount_in"],
            "min_amount_out": swap["min_amount_out"],
            "expires_at_unix": swap["expires_at_unix"],
            "raw": {
                "quote": quote,
                "swap": swap,
            },
        }

    def get_status(self, tx_or_request_id: str) -> Dict[str, Any]:
        """GET /v1/status/{id} to inspect settlement lifecycle state."""
        encoded = urllib.parse.quote(tx_or_request_id, safe="")
        return self._request("GET", f"/v1/status/{encoded}")

    def relay_sidecar_webhook(self, req: Mapping[str, Any]) -> Dict[str, Any]:
        """POST /v1/sidecar/relay to forward or RAM-buffer an HMAC-signed webhook."""
        return self._request("POST", "/v1/sidecar/relay", req)

    def create_checkout_link(
        self,
        *,
        amount: float | int | str,
        receive_coin: str,
        destination: str = "",
        base_url: Optional[str] = None,
        mode: str = "stream",
        expires_in_secs: int = DEFAULT_CHECKOUT_EXPIRES_IN_SECS,
        encrypted_order_ref: str = "",
        merchant_pubkey_hybrid: str = "",
        merchant_sig_hybrid: str = "",
        now_unix: Optional[int] = None,
        theme: Optional[CheckoutTheme | Mapping[str, Any]] = None,
    ) -> CheckoutLink:
        """Generate a `/pay#<b64u>` link using client base_url and default payout address if omitted."""
        dest = destination.strip() or self._default_payout_addresses.get(
            receive_coin.strip().upper(), ""
        )
        return create_checkout_link(
            destination=dest,
            amount=amount,
            receive_coin=receive_coin,
            base_url=self.base_url if base_url is None else base_url,
            mode=mode,
            expires_in_secs=expires_in_secs,
            encrypted_order_ref=encrypted_order_ref,
            merchant_pubkey_hybrid=merchant_pubkey_hybrid,
            merchant_sig_hybrid=merchant_sig_hybrid,
            now_unix=now_unix,
            theme=theme,
        )

    def wait_for_payment(
        self,
        tx_or_request_id: str,
        *,
        poll_interval_ms: float = DEFAULT_WAIT_POLL_INTERVAL_MS,
        timeout_ms: float = DEFAULT_WAIT_TIMEOUT_MS,
        on_update: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ) -> Dict[str, Any]:
        """Poll GET /v1/status/{id} until a terminal status (completed, failed, expired, refunded, or pool_rejected)."""
        interval_secs = (
            poll_interval_ms / 1000.0
            if math.isfinite(poll_interval_ms) and poll_interval_ms > 0
            else DEFAULT_WAIT_POLL_INTERVAL_MS / 1000.0
        )
        timeout_secs = (
            timeout_ms / 1000.0
            if math.isfinite(timeout_ms) and timeout_ms > 0
            else DEFAULT_WAIT_TIMEOUT_MS / 1000.0
        )
        deadline = time.monotonic() + timeout_secs
        while True:
            status = self.get_status(tx_or_request_id)
            if on_update is not None:
                on_update(status)
            if status.get("status") in TERMINAL_SWAP_STATUSES:
                return status
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for payment {tx_or_request_id}")
            time.sleep(min(interval_secs, remaining))

    def poll_until_confirmed(
        self,
        tx_or_request_id: str,
        *,
        interval_secs: float = 3.0,
        timeout_secs: float = 300.0,
    ) -> Dict[str, Any]:
        """Poll GET /v1/status/{id} until status is completed, failed, expired, refunded, or pool_rejected."""
        deadline = time.monotonic() + timeout_secs
        while True:
            status = self.get_status(tx_or_request_id)
            if status.get("status") in TERMINAL_SWAP_STATUSES:
                return status
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out polling {tx_or_request_id}")
            time.sleep(min(interval_secs, remaining))
