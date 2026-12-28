from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

import requests

from core.config import AppSettings, DEFAULT_CONTROLLER_PORT, get_app_data_dir
from core.servers import ProxyCandidate

LOCAL_NET_IPV4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]
LOCAL_NET_IPV6 = ["fc00::/7", "fe80::/10"]


def find_singbox_binary() -> Path:
    candidates: list[Path] = []
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidates.append(Path(meipass) / "bin" / "sing-box.exe")
            candidates.append(Path(meipass) / "sing-box.exe")
        exe_dir = Path(sys.executable).resolve().parent
        candidates.append(exe_dir / "bin" / "sing-box.exe")
        candidates.append(exe_dir / "sing-box.exe")
    else:
        here = Path(__file__).resolve().parent.parent
        candidates.append(here / "bin" / "sing-box.exe")
    for p in candidates:
        if p.is_file():
            return p
    return candidates[0]


def _ip_mode_flags(ip_mode: str) -> tuple[bool, bool, str | None]:
    if ip_mode == "ipv4_only":
        return True, False, "ipv4_only"
    if ip_mode == "ipv6_only":
        return False, True, "ipv6_only"
    if ip_mode == "prefer_ipv4":
        return True, True, "prefer_ipv4"
    return True, True, None


def build_singbox_config(
    candidate: ProxyCandidate,
    settings: AppSettings,
    bearer_token: str,
    controller_secret: str,
) -> dict:
    has_ipv4, has_ipv6, dns_strategy = _ip_mode_flags(settings.ip_mode)
    doh_url = settings.effective_doh_url()

    dns_servers: list[dict] = [{"type": "local", "tag": "local-dns"}]
    final_dns = "local-dns"
    if doh_url:
        parsed = urlsplit(doh_url)
        host = (parsed.hostname or "1.1.1.1").strip("[]")
        srv: dict = {
            "type": "https",
            "tag": "remote-dns",
            "server": host,
            "detour": "proxy-out",
        }
        if parsed.port and parsed.port != 443:
            srv["server_port"] = parsed.port
        if parsed.path and parsed.path != "/dns-query":
            srv["path"] = parsed.path
        if any(ch.isalpha() for ch in host):
            srv["domain_resolver"] = "local-dns"
        dns_servers.append(srv)
        final_dns = "remote-dns"

    dns_block: dict = {
        "servers": dns_servers,
        "final": final_dns,
        "disable_cache": False,
    }
    if dns_strategy:
        dns_block["strategy"] = dns_strategy

    inbounds: list[dict] = []
    if settings.mode == "tun":
        tun_addrs = []
        if has_ipv4:
            tun_addrs.append("172.19.0.1/30")
        if has_ipv6:
            tun_addrs.append("fdfe:dcba:9876::1/126")
        tun_in: dict = {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "FoxyVPN",
            "address": tun_addrs,
            "mtu": max(1280 if has_ipv6 else 576, int(settings.mtu or 1400)),
            "auto_route": True,
            "strict_route": True,
            "stack": "gvisor",
        }
        if settings.bypass_local_network:
            excl = []
            if has_ipv4:
                excl.extend(LOCAL_NET_IPV4)
            if has_ipv6:
                excl.extend(LOCAL_NET_IPV6)
            if excl:
                tun_in["route_exclude_address"] = excl
        inbounds.append(tun_in)

    inbounds.append(
        {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": settings.socks_bind_address or "127.0.0.1",
            "listen_port": int(settings.socks_port),
            "reuse_addr": True,
        }
    )

    server_addr = settings.custom_edge_address.strip() or candidate.host
    server_name = settings.custom_sni.strip() or candidate.host

    tls_cfg: dict = {
        "enabled": True,
        "server_name": server_name,
        "alpn": ["http/1.1"],
        "utls": {
            "enabled": True,
            "fingerprint": settings.utls_fingerprint or "firefox",
        },
    }
    if settings.tls_fragment_mode in ("record", "combined"):
        tls_cfg["record_fragment"] = True
    if settings.tls_fragment_mode in ("packet", "combined"):
        tls_cfg["fragment"] = True
        tls_cfg["fragment_fallback_delay"] = f"{max(50, int(settings.fragment_fallback_delay_ms))}ms"

    proxy_out: dict = {
        "type": "http",
        "tag": "proxy-out",
        "server": server_addr,
        "server_port": int(candidate.port),
        "headers": {
            "Proxy-Authorization": f"Bearer {bearer_token}",
        },
        "domain_resolver": "local-dns",
        "tls": tls_cfg,
    }

    # NOTE: outbound domain_strategy is a FATAL legacy option in
    # sing-box 1.14; the resolve route rule below does the job instead.

    outbounds: list[dict] = [
        {"type": "direct", "tag": "direct-out"},
    ]

    if settings.upstream_proxy_enabled and settings.upstream_proxy_host.strip():
        proxy_out["detour"] = "upstream-detour"
        up_out: dict = {
            "type": "http" if settings.upstream_proxy_type == "http" else "socks",
            "tag": "upstream-detour",
            "server": settings.upstream_proxy_host.strip(),
            "server_port": int(settings.upstream_proxy_port),
            "domain_resolver": "local-dns",
        }
        if settings.upstream_proxy_type != "http":
            up_out["version"] = "5"
        if settings.upstream_proxy_username:
            up_out["username"] = settings.upstream_proxy_username
            up_out["password"] = settings.upstream_proxy_password
        outbounds.append(up_out)

    outbounds.insert(1, proxy_out)

    rules: list[dict] = [
        {"protocol": "dns", "action": "hijack-dns"},
        {"port": 53, "action": "hijack-dns"},
        {"port": 853, "action": "reject"},
    ]
    if settings.bypass_local_network:
        local_cidrs = []
        if has_ipv4:
            local_cidrs.extend(LOCAL_NET_IPV4)
        if has_ipv6:
            local_cidrs.extend(LOCAL_NET_IPV6)
        if local_cidrs:
            rules.append({"ip_cidr": local_cidrs, "outbound": "direct-out"})
    if dns_strategy in ("ipv4_only", "prefer_ipv4", "ipv6_only"):
        # Resolve the *target* locally with the chosen strategy; otherwise the
        # Fastly endpoint resolves CONNECT hostnames itself and may return an
        # IPv6-only exit even when the user asked for IPv4 (seen in the wild:
        # exit verified as IPv6 while ip_mode was prefer_ipv4).
        rules.append({"action": "resolve", "strategy": dns_strategy})
    if not has_ipv6:
        rules.append({"ip_version": 6, "action": "reject"})
    if not has_ipv4:
        rules.append({"ip_version": 4, "action": "reject"})

    return {
        "log": {"level": "info", "timestamp": True},
        "dns": dns_block,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": "proxy-out",
            "auto_detect_interface": True,
            "default_domain_resolver": "local-dns",
        },
        "experimental": {
            "cache_file": {"enabled": False},
            "clash_api": {
                "external_controller": f"127.0.0.1:{DEFAULT_CONTROLLER_PORT}",
                "secret": controller_secret,
                "default_mode": "Rule",
            },
        },
    }


class SingBoxRunner:
    def __init__(self, on_log: Callable[[str], None]) -> None:
        self._on_log = on_log
        self._proc: subprocess.Popen | None = None
        self._log_thread: threading.Thread | None = None
        self._config_path = get_app_data_dir() / "singbox_runtime.json"
        self.controller_secret = ""
        self._lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def start(self, candidate: ProxyCandidate, settings: AppSettings, bearer_token: str) -> None:
        binary = find_singbox_binary()
        if not binary.is_file():
            raise FileNotFoundError(f"sing-box.exe not found at {binary}")

        self.stop()
        self.controller_secret = secrets.token_hex(16)
        cfg = build_singbox_config(candidate, settings, bearer_token, self.controller_secret)
        self._config_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        check = subprocess.run(
            [str(binary), "check", "-c", str(self._config_path)],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=creation_flags,
        )
        if check.returncode != 0:
            err = (check.stderr or check.stdout or "Invalid sing-box config").strip()
            raise RuntimeError(f"sing-box config check failed: {err}")

        with self._lock:
            self._proc = subprocess.Popen(
                [str(binary), "run", "-c", str(self._config_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=creation_flags,
            )
            self._log_thread = threading.Thread(
                target=self._pump_logs, args=(self._proc,), daemon=True
            )
            self._log_thread.start()

        time.sleep(0.45)
        if self._proc.poll() is not None:
            raise RuntimeError(f"sing-box exited immediately with code {self._proc.returncode}")

    def _pump_logs(self, proc: subprocess.Popen) -> None:
        if not proc.stdout:
            return
        try:
            for line in proc.stdout:
                line = line.rstrip()
                if line:
                    self._on_log(line)
        except Exception:
            pass

    def stop(self) -> None:
        with self._lock:
            proc = self._proc
            self._proc = None
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=4)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            if self._config_path.is_file():
                self._config_path.unlink()
        except Exception:
            pass

    def fetch_traffic_snapshot(self) -> tuple[int, int] | None:
        """Reads one (up_bps, down_bps) sample from sing-box clash_api /traffic."""
        if not self.is_running or not self.controller_secret:
            return None
        try:
            url = f"http://127.0.0.1:{DEFAULT_CONTROLLER_PORT}/traffic"
            with requests.get(
                url,
                headers={"Authorization": f"Bearer {self.controller_secret}"},
                stream=True,
                timeout=1.5,
            ) as resp:
                if resp.status_code != 200:
                    return None
                for line in resp.iter_lines(decode_unicode=True):
                    if line:
                        data = json.loads(line)
                        return int(data.get("up", 0)), int(data.get("down", 0))
        except Exception:
            return None
        return None
