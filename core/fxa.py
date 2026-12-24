from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
from typing import Callable
from urllib.parse import urlsplit

import requests

from core.config import (
    FIREFOX_CLIENT_ID,
    OAUTH_SCOPE,
    PROTOCOL_VERSION,
    RemoteConfigManager,
    request_with_relayer,
)
from core.storage import RuntimeAuth, TokenStore

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_ACCESS_TOKEN_TTL_SECONDS = 24 * 60 * 60


class FxaError(Exception):
    def __init__(self, message: str, errno: int | None = None, status_code: int | None = None):
        super().__init__(message)
        self.errno = errno
        self.status_code = status_code

    @property
    def is_unconfirmed(self) -> bool:
        msg = str(self).lower()
        return self.errno in (104, 138) or (
            self.status_code in (400, 401) and ("unconfirmed" in msg or "unverified" in msg)
        )

    @property
    def is_permanent_refresh_error(self) -> bool:
        msg = str(self).lower()
        return self.errno == 108 or (
            self.status_code == 400 and ("invalid_grant" in msg or "invalid token" in msg)
        )


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _hkdf(ikm: bytes, info: str, length: int, salt: bytes | None = None) -> bytes:
    if salt is None:
        salt = b"\x00" * 32
    prk = _hmac_sha256(salt, ikm)
    info_b = info.encode("utf-8")
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = _hmac_sha256(prk, prev + info_b + bytes([counter]))
        out.extend(prev)
        counter += 1
    return bytes(out[:length])


def derive_hawk_credentials(session_token_hex: str) -> tuple[str, bytes]:
    raw = bytes.fromhex(session_token_hex)
    expanded = _hkdf(raw, f"{PROTOCOL_VERSION}sessionToken", 64)
    return expanded[:32].hex(), expanded[32:64]


def hawk_header(method: str, url: str, token_id: str, hmac_key: bytes, body: bytes = b"") -> str:
    parsed = urlsplit(url)
    ts = str(int(time.time()))
    nonce = base64.urlsafe_b64encode(secrets.token_bytes(6)).rstrip(b"=").decode("ascii")
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    payload_hash = ""
    if body:
        h = hashlib.sha256()
        h.update(b"hawk.1.payload\napplication/json\n")
        h.update(body)
        h.update(b"\n")
        payload_hash = base64.b64encode(h.digest()).decode("ascii")

    normalized = (
        f"hawk.1.header\n{ts}\n{nonce}\n{method.upper()}\n{path}\n"
        f"{parsed.hostname}\n{port}\n{payload_hash}\n\n"
    )
    mac = base64.b64encode(_hmac_sha256(hmac_key, normalized.encode("utf-8"))).decode("ascii")
    header = f'Hawk id="{token_id}", ts="{ts}", nonce="{nonce}", mac="{mac}"'
    if payload_hash:
        header += f', hash="{payload_hash}"'
    return header


def clean_session_token(raw: str) -> str:
    return re.sub(r'[\s"]', "", raw.strip()).lower()


class FxaAuthClient:
    def __init__(self, remote_config: RemoteConfigManager, token_store: TokenStore) -> None:
        self.remote_config = remote_config
        self.token_store = token_store
        self.session = requests.Session()

    def get_login_url(self) -> str:
        return self.remote_config.current.endpoints.login

    def _base_headers(self, is_oauth: bool = False) -> dict[str, str]:
        headers = dict(self.remote_config.current.control_plane_headers)
        if is_oauth:
            headers["User-Agent"] = self.remote_config.current.browser_ua
        headers["Content-Type"] = "application/json"
        return headers

    def _post_json(
        self,
        url: str,
        payload: dict,
        session_token: str | None = None,
        fallback_url: str | None = None,
        is_oauth: bool = False,
    ) -> dict:
        import json

        body_bytes = json.dumps(payload).encode("utf-8")

        def do_req(target: str) -> requests.Response:
            headers = self._base_headers(is_oauth=is_oauth)
            if session_token:
                tid, key = derive_hawk_credentials(session_token)
                headers["Authorization"] = hawk_header("POST", target, tid, key, body_bytes)
            return request_with_relayer(
                self.session,
                self.remote_config,
                "POST",
                target,
                headers=headers,
                data=body_bytes,
                timeout=25,
            )

        resp = do_req(url)
        if resp.status_code == 406 and fallback_url and fallback_url != url:
            try:
                fb = do_req(fallback_url)
                if fb.ok or (fb.status_code == 400 and "invalid_grant" in fb.text.lower()):
                    resp = fb
            except Exception:
                pass

        if resp.status_code >= 400:
            if resp.status_code == 406:
                raise FxaError(
                    "Mozilla bot protection returned HTTP 406. Try switching networks or signing in directly with an Access Token.",
                    status_code=406,
                )
            try:
                err = resp.json()
            except Exception:
                err = {}
            errno = err.get("errno")
            msg = err.get("message") or err.get("error") or resp.text[:200] or f"HTTP {resp.status_code}"
            raise FxaError(str(msg), errno=errno, status_code=resp.status_code)

        return resp.json() if resp.text.strip() else {}

    def is_session_verified(self, session_token: str) -> bool:
        clean = clean_session_token(session_token)
        if not HEX64_RE.match(clean):
            return False
        url = self.remote_config.current.endpoints.recovery_status
        tid, key = derive_hawk_credentials(clean)
        headers = self._base_headers()
        headers["Authorization"] = hawk_header("GET", url, tid, key)
        try:
            resp = request_with_relayer(
                self.session,
                self.remote_config,
                "GET",
                url,
                headers=headers,
                timeout=20,
            )
            if resp.status_code != 200:
                return False
            return bool(resp.json().get("verified", False))
        except Exception:
            return False

    def complete_login(
        self,
        session_token: str,
        on_status: Callable[[str], None] | None = None,
        max_poll_attempts: int = 30,
    ) -> RuntimeAuth:
        clean = clean_session_token(session_token)
        if not HEX64_RE.match(clean):
            raise FxaError("Invalid sessionToken format (expected 64 hex characters).")

        verified = False
        for attempt in range(max_poll_attempts):
            if self.is_session_verified(clean):
                verified = True
                break
            if on_status:
                on_status(f"Waiting for email/session confirmation ({attempt + 1}/{max_poll_attempts})…")
            time.sleep(2.5)

        if not verified:
            raise FxaError("Session verification timed out. Please confirm your sign-in and retry.", status_code=408)

        if on_status:
            on_status("Exchanging session for VPN tokens…")

        ep = self.remote_config.current.endpoints
        data: dict | None = None
        try:
            data = self._post_json(
                ep.oauth_token,
                {
                    "client_id": FIREFOX_CLIENT_ID,
                    "grant_type": "fxa-credentials",
                    "scope": OAUTH_SCOPE,
                    "access_type": "offline",
                },
                session_token=clean,
                fallback_url=ep.oauth_fallback,
                is_oauth=True,
            )
            if not data.get("access_token"):
                data = None
        except Exception:
            data = None

        if data is None:
            data = self._exchange_pkce(clean)

        access_token = str(data.get("access_token") or "").strip()
        if not access_token:
            raise FxaError("Firefox Accounts returned no access token.")
        refresh_token = str(data.get("refresh_token") or "").strip() or None
        expires_in = int(data.get("expires_in") or DEFAULT_ACCESS_TOKEN_TTL_SECONDS)

        auth = RuntimeAuth(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at_epoch_seconds=int(time.time()) + expires_in,
        )
        self.token_store.save(auth)
        self.destroy_session(clean)
        return auth

    def _exchange_pkce(self, session_token: str) -> dict:
        ep = self.remote_config.current.endpoints
        verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
            .rstrip(b"=")
            .decode("ascii")
        )
        state = base64.urlsafe_b64encode(secrets.token_bytes(16)).rstrip(b"=").decode("ascii")

        auth_resp = self._post_json(
            ep.authorization,
            {
                "client_id": FIREFOX_CLIENT_ID,
                "response_type": "code",
                "scope": OAUTH_SCOPE,
                "state": state,
                "access_type": "offline",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
            session_token=session_token,
            is_oauth=True,
        )
        code = str(auth_resp.get("code") or "")
        if not code or auth_resp.get("state") != state:
            raise FxaError("Invalid OAuth authorization response.")

        return self._post_json(
            ep.oauth_token,
            {
                "client_id": FIREFOX_CLIENT_ID,
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
            },
            fallback_url=ep.oauth_fallback,
            is_oauth=True,
        )

    def save_direct_access_token(self, access_token: str, refresh_token: str | None = None) -> RuntimeAuth:
        token = access_token.strip()
        if not token:
            raise FxaError("Access token cannot be empty.")
        if "@" in token or any(ch.isspace() for ch in token) or len(token) < 32:
            raise FxaError(
                "That does not look like a Firefox Access Token (do not enter your email). "
                "Please use 'Sign in with Firefox (Auto Sync)' above."
            )
        auth = RuntimeAuth(
            access_token=token,
            refresh_token=(refresh_token.strip() if refresh_token else None),
            expires_at_epoch_seconds=int(time.time()) + DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
        )
        self.token_store.save(auth)
        return auth

    def ensure_fresh_token(self, force: bool = False) -> RuntimeAuth:
        current = self.token_store.load()
        if not current:
            raise FxaError("Not signed in.")
        if not force and current.is_access_token_valid():
            return current
        if not current.refresh_token:
            return current

        ep = self.remote_config.current.endpoints
        data = self._post_json(
            ep.oauth_token,
            {
                "client_id": FIREFOX_CLIENT_ID,
                "grant_type": "refresh_token",
                "refresh_token": current.refresh_token,
                "scope": OAUTH_SCOPE,
            },
            fallback_url=ep.oauth_fallback,
            is_oauth=True,
        )
        access_token = str(data.get("access_token") or "").strip()
        if not access_token:
            raise FxaError("FxA returned no access token for refresh grant.")
        expires_in = int(data.get("expires_in") or DEFAULT_ACCESS_TOKEN_TTL_SECONDS)
        renewed = RuntimeAuth(
            access_token=access_token,
            refresh_token=str(data.get("refresh_token") or "").strip() or current.refresh_token,
            expires_at_epoch_seconds=int(time.time()) + expires_in,
        )
        self.token_store.save(renewed)
        return renewed

    def destroy_session(self, session_token: str) -> None:
        clean = clean_session_token(session_token)
        if not HEX64_RE.match(clean):
            return
        try:
            url = self.remote_config.current.endpoints.session_destroy
            body = b"{}"
            tid, key = derive_hawk_credentials(clean)
            headers = self._base_headers()
            headers["Authorization"] = hawk_header("POST", url, tid, key, body)
            self.session.post(url, data=body, headers=headers, timeout=10)
        except Exception:
            pass
