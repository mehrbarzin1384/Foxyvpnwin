from __future__ import annotations

import base64
import json
from dataclasses import dataclass

import requests

from core.config import RemoteConfigManager, request_with_relayer


class GuardianError(Exception):
    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


class TokenInvalidError(GuardianError):
    pass


class QuotaExceededError(GuardianError):
    def __init__(self, message: str, quota_max: int | None = None, quota_reset: int | None = None):
        super().__init__(message, status_code=429)
        self.quota_max = quota_max
        self.quota_remaining = 0
        self.quota_reset = quota_reset


@dataclass
class ProxyPass:
    token: str
    expires_at_epoch_seconds: int | None = None
    quota_max: int | None = None
    quota_remaining: int | None = None
    quota_reset: int | None = None


@dataclass
class Entitlement:
    max_bytes: int | None = None
    quota_remaining: int | None = None
    limited_bandwidth: bool = True


def _header_int(headers: requests.structures.CaseInsensitiveDict, *names: str) -> int | None:
    for n in names:
        val = headers.get(n)
        if val is not None:
            try:
                return int(str(val).strip())
            except ValueError:
                pass
    return None


def _jwt_expiry(token: str) -> int | None:
    parts = token.split(".")
    if len(parts) < 2:
        return None
    try:
        payload = parts[1]
        payload += "=" * ((4 - len(payload) % 4) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8"))
        exp = data.get("exp")
        return int(exp) if exp else None
    except Exception:
        return None


class GuardianClient:
    def __init__(self, remote_config: RemoteConfigManager) -> None:
        self.remote_config = remote_config
        self.session = requests.Session()

    def _headers(self, access_token: str) -> dict[str, str]:
        h = dict(self.remote_config.current.guardian_headers)
        h["Authorization"] = f"Bearer {access_token}"
        return h

    def fetch_proxy_pass(self, access_token: str) -> ProxyPass:
        url = self.remote_config.current.endpoints.guardian_token
        resp = request_with_relayer(
            self.session,
            self.remote_config,
            "GET",
            url,
            headers=self._headers(access_token),
            timeout=25,
        )

        if resp.status_code in (401, 403):
            raise TokenInvalidError("Access token was rejected by Guardian.", resp.status_code)

        if resp.status_code == 429:
            rem = _header_int(resp.headers, "X-Quota-Remaining", "Quota-Remaining")
            if rem is not None and rem <= 0:
                raise QuotaExceededError(
                    "Account proxy quota exceeded.",
                    quota_max=_header_int(resp.headers, "X-Quota-Limit", "Quota-Limit"),
                    quota_reset=_header_int(resp.headers, "X-Quota-Reset", "Quota-Reset"),
                )
            raise GuardianError("Guardian rate-limited the request. Try again shortly.", 429)

        if resp.status_code == 406:
            raise GuardianError(
                "Mozilla bot protection returned HTTP 406 from vpn.mozilla.org.", 406
            )

        if resp.status_code != 200:
            raise GuardianError(f"Failed to fetch proxy pass: HTTP {resp.status_code}", resp.status_code)

        data = resp.json()
        token = str(data.get("token") or "").strip()
        if not token:
            raise GuardianError("Guardian response did not contain a valid proxy pass token.")

        expires_at = data.get("expires_at")
        try:
            expires_at = int(expires_at) if expires_at else _jwt_expiry(token)
        except Exception:
            expires_at = _jwt_expiry(token)

        return ProxyPass(
            token=token,
            expires_at_epoch_seconds=expires_at,
            quota_max=_header_int(resp.headers, "X-Quota-Limit", "Quota-Limit"),
            quota_remaining=_header_int(resp.headers, "X-Quota-Remaining", "Quota-Remaining"),
            quota_reset=_header_int(resp.headers, "X-Quota-Reset", "Quota-Reset"),
        )

    def activate_guardian(self, access_token: str) -> Entitlement:
        url = self.remote_config.current.endpoints.guardian_activate
        resp = request_with_relayer(
            self.session,
            self.remote_config,
            "POST",
            url,
            headers=self._headers(access_token),
            timeout=25,
        )
        if resp.status_code != 200:
            raise GuardianError(
                f"Failed to activate Guardian entitlement: HTTP {resp.status_code}",
                resp.status_code,
            )
        return self._parse_entitlement(resp.json() if resp.text.strip() else {})

    def fetch_entitlement(self, access_token: str) -> Entitlement:
        url = self.remote_config.current.endpoints.guardian_status
        resp = request_with_relayer(
            self.session,
            self.remote_config,
            "GET",
            url,
            headers=self._headers(access_token),
            timeout=20,
        )
        if resp.status_code != 200:
            raise GuardianError(f"Status request failed: HTTP {resp.status_code}", resp.status_code)
        return self._parse_entitlement(resp.json() if resp.text.strip() else {})

    @staticmethod
    def _parse_entitlement(body: dict) -> Entitlement:
        def pick_int(*keys: str) -> int | None:
            for k in keys:
                val = body.get(k)
                if val is not None:
                    try:
                        n = int(val)
                        if n >= 0:
                            return n
                    except (ValueError, TypeError):
                        pass
            return None

        max_b = pick_int("maxBytes", "max_bytes", "quota_limit")
        rem_b = pick_int("quota_remaining", "quotaRemaining")
        limited = bool(body.get("limited_bandwidth", body.get("limitedBandwidth", max_b is not None or rem_b is not None)))
        return Entitlement(max_bytes=max_b, quota_remaining=rem_b, limited_bandwidth=limited)
