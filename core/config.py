from __future__ import annotations

import json
import os
import platform
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

import requests

APP_NAME = "FoxyVPN"
APP_VERSION = "1.2.0-win"
DEFAULT_SOCKS_PORT = 10808
DEFAULT_CONTROLLER_PORT = 19090

FIREFOX_CLIENT_ID = "5882386c6d801776"
OAUTH_SCOPE = "profile https://identity.mozilla.com/apps/vpn"
PROTOCOL_VERSION = "identity.mozilla.com/picl/v1/"

REMOTE_CONFIG_URLS = (
    "https://raw.githubusercontent.com/Vauth/FoxyConfig/main/config.json",
    "https://cdn.jsdelivr.net/gh/Vauth/FoxyConfig@main/config.json",
)


def get_app_data_dir() -> Path:
    base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    path = Path(base) / APP_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def _windows_version() -> str:
    try:
        return platform.version() or "10.0"
    except Exception:
        return "10.0"


def resolve_placeholders(raw: str) -> str:
    ver = _windows_version()
    return (
        raw.replace("${android_version}", ver)
        .replace("{android_version}", ver)
        .replace("${os_version}", ver)
        .replace("{os_version}", ver)
        .replace("${android_sdk}", "34")
        .replace("{android_sdk}", "34")
    )


@dataclass
class Endpoints:
    guardian_token: str = "https://vpn.mozilla.org/api/v1/fpn/token"
    guardian_status: str = "https://vpn.mozilla.org/api/v1/fpn/status"
    guardian_activate: str = "https://vpn.mozilla.org/api/v1/fpn/activate"
    oauth_token: str = "https://oauth.accounts.firefox.com/v1/token"
    oauth_fallback: str = "https://api.accounts.firefox.com/v1/oauth/token"
    authorization: str = "https://api.accounts.firefox.com/v1/oauth/authorization"
    recovery_status: str = "https://api.accounts.firefox.com/v1/recovery_email/status"
    session_destroy: str = "https://api.accounts.firefox.com/v1/session/destroy"
    login: str = "https://accounts.firefox.com/signin"
    server_list: str = (
        "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"
    )
    product_details: str = "https://product-details.mozilla.org/1.0/firefox_versions.json"
    exit_check: str = "https://www.cloudflare.com/cdn-cgi/trace"
    exit_check_ipv4: str = "https://api4.ipify.org?format=json"
    latency_probe: str = "https://www.gstatic.com/generate_204"


@dataclass
class RemoteConfig:
    version: int = 1
    endpoints: Endpoints = field(default_factory=Endpoints)
    control_plane_headers: dict[str, str] = field(
        default_factory=lambda: {
            "User-Agent": f"MozillaVPN/2.24.0 (sys:windows {_windows_version()})",
            "Accept": "*/*",
            "Accept-Encoding": "identity",
        }
    )
    guardian_headers: dict[str, str] = field(
        default_factory=lambda: {
            "User-Agent": f"MozillaVPN/2.24.0 (sys:windows {_windows_version()})",
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "Content-Type": "application/json",
            "Cache-Control": "max-age=0",
        }
    )
    browser_ua: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:136.0) Gecko/20100101 Firefox/136.0"
    )
    relayers: dict[str, str] = field(default_factory=dict)
    failover_codes: set[int] = field(default_factory=lambda: {406, 451})


class RemoteConfigManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._file = get_app_data_dir() / "foxy_config.json"
        self.current = RemoteConfig()
        self._load_cached()

    def _load_cached(self) -> None:
        if not self._file.is_file():
            return
        try:
            raw = json.loads(self._file.read_text(encoding="utf-8"))
            parsed = self._parse(raw)
            if parsed:
                self.current = parsed
        except Exception:
            pass

    def refresh(self) -> bool:
        for url in REMOTE_CONFIG_URLS:
            try:
                resp = requests.get(
                    url,
                    headers={"Accept": "application/json", "Cache-Control": "no-cache"},
                    timeout=8,
                )
                if resp.status_code != 200:
                    continue
                data = resp.json()
                parsed = self._parse(data)
                if parsed:
                    with self._lock:
                        self.current = parsed
                    self._file.write_text(json.dumps(data, indent=2), encoding="utf-8")
                    return True
            except Exception:
                continue
        return False

    @staticmethod
    def _parse(data: dict[str, Any]) -> RemoteConfig | None:
        if not isinstance(data, dict):
            return None
        ep_raw = data.get("endpoints") or {}
        g_ep = ep_raw.get("guardian") or {}
        c_ep = ep_raw.get("controlPlane") or ep_raw.get("control_plane") or {}
        defaults = Endpoints()
        endpoints = Endpoints(
            guardian_token=g_ep.get("token") or defaults.guardian_token,
            guardian_status=g_ep.get("status") or defaults.guardian_status,
            guardian_activate=g_ep.get("activate") or defaults.guardian_activate,
            oauth_token=c_ep.get("oauthToken") or c_ep.get("oauth_token") or defaults.oauth_token,
            oauth_fallback=c_ep.get("oauthFallback") or c_ep.get("oauth_fallback") or defaults.oauth_fallback,
            authorization=c_ep.get("authorization") or defaults.authorization,
            recovery_status=c_ep.get("recoveryStatus") or c_ep.get("recovery_status") or defaults.recovery_status,
            session_destroy=c_ep.get("sessionDestroy") or c_ep.get("session_destroy") or defaults.session_destroy,
            login=(
                defaults.login
                if "fx_desktop_v3" in str(c_ep.get("login") or "")
                else (c_ep.get("login") or defaults.login)
            ),
            server_list=ep_raw.get("serverList") or ep_raw.get("server_list") or defaults.server_list,
            product_details=ep_raw.get("productDetails") or ep_raw.get("product_details") or defaults.product_details,
            exit_check=ep_raw.get("exitCheck") or ep_raw.get("exit_check") or defaults.exit_check,
            latency_probe=ep_raw.get("latencyProbe") or ep_raw.get("latency_probe") or defaults.latency_probe,
        )
        cfg = RemoteConfig(
            version=int(data.get("version", 1)),
            endpoints=endpoints,
        )
        cp = (data.get("controlPlane") or data.get("control_plane") or {}).get("headers")
        if isinstance(cp, dict) and cp:
            cfg.control_plane_headers = {
                str(k): resolve_placeholders(str(v)) for k, v in cp.items()
            }
        gh = (data.get("guardian") or {}).get("headers")
        if isinstance(gh, dict) and gh:
            cfg.guardian_headers = {
                str(k): resolve_placeholders(str(v)) for k, v in gh.items()
            }
        bh = (data.get("browser") or {}).get("headers")
        if isinstance(bh, dict) and bh.get("User-Agent"):
            cfg.browser_ua = resolve_placeholders(str(bh["User-Agent"]))
        relayers = data.get("relayers")
        if isinstance(relayers, dict):
            cfg.relayers = {
                str(k): str(v).strip() for k, v in relayers.items() if str(v).strip()
            }
        fc = data.get("failoverCodes") or data.get("failover_codes")
        if isinstance(fc, list) and fc:
            cfg.failover_codes = {int(c) for c in fc}
        return cfg


def request_with_relayer(
    session: requests.Session,
    remote_config: RemoteConfigManager,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: int = 25,
) -> requests.Response:
    """Performs HTTP request directly, failing over to configured FoxyVPN relayers on 406/451."""
    resp = session.request(method, url, headers=headers, data=data, timeout=timeout)
    if resp.status_code not in remote_config.current.failover_codes:
        return resp

    relayers = list(remote_config.current.relayers.values())
    for host in relayers:
        clean_host = host.strip().rstrip("/")
        if not clean_host:
            continue
        if clean_host.startswith("http://") or clean_host.startswith("https://"):
            relay_url = f"{clean_host}/?url={quote(url, safe='')}"
        else:
            relay_url = f"https://{clean_host}/?url={quote(url, safe='')}"
        try:
            r = session.request(method, relay_url, headers=headers, data=data, timeout=timeout)
            if r.status_code not in remote_config.current.failover_codes:
                return r
            resp = r
        except Exception:
            continue
    return resp


@dataclass
class AppSettings:
    mode: str = "system_proxy"  # system_proxy | proxy_only | tun
    socks_port: int = DEFAULT_SOCKS_PORT
    socks_bind_address: str = "127.0.0.1"
    http_version: int = 2  # 1 or 2
    ip_mode: str = "ipv4_only"  # dual | prefer_ipv4 | ipv4_only | ipv6_only
    dns_provider: str = "cloudflare"  # system | cloudflare | google | quad9 | custom
    custom_doh_url: str = ""
    bypass_local_network: bool = True
    tls_fragment_mode: str = "off"  # off | record | packet | combined
    fragment_fallback_delay_ms: int = 500
    utls_fingerprint: str = "firefox"  # chrome | firefox | safari | edge | random
    custom_edge_address: str = ""
    custom_sni: str = ""
    selected_country_code: str = "US"
    selected_city_code: str = ""
    upstream_proxy_enabled: bool = False
    upstream_proxy_type: str = "socks5"  # socks5 | http
    upstream_proxy_host: str = ""
    upstream_proxy_port: int = 1080
    upstream_proxy_username: str = ""
    upstream_proxy_password: str = ""
    mtu: int = 1400
    max_concurrent_streams: int = 64

    def effective_doh_url(self) -> str:
        presets = {
            "cloudflare": "https://1.1.1.1/dns-query",
            "google": "https://8.8.8.8/dns-query",
            "quad9": "https://9.9.9.9/dns-query",
        }
        if self.dns_provider == "system":
            return ""
        if self.dns_provider == "custom":
            return self.custom_doh_url.strip()
        return presets.get(self.dns_provider, "https://1.1.1.1/dns-query")


class SettingsManager:
    def __init__(self) -> None:
        self._file = get_app_data_dir() / "settings.json"
        self.settings = self._load()

    def _load(self) -> AppSettings:
        if not self._file.is_file():
            return AppSettings()
        try:
            raw = json.loads(self._file.read_text(encoding="utf-8"))
            valid = {f for f in AppSettings.__dataclass_fields__}
            filtered = {k: v for k, v in raw.items() if k in valid}
            return AppSettings(**filtered)
        except Exception:
            return AppSettings()

    def save(self) -> None:
        tmp = self._file.with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(self.settings), indent=2), encoding="utf-8")
        tmp.replace(self._file)
