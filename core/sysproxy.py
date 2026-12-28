from __future__ import annotations

import ctypes
import json
import sys
from pathlib import Path

try:
    import winreg
except ImportError:  # non-Windows (Linux CI / smoke tests)
    winreg = None  # type: ignore[assignment]

INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
INTERNET_OPTION_SETTINGS_CHANGED = 39
INTERNET_OPTION_REFRESH = 37

DEFAULT_BYPASS = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"


def _notify_wininet() -> None:
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        wininet.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)
    except Exception:
        pass


class SystemProxyController:
    """Safely enables/disables Windows WinINet system proxy and restores prior settings.

    Prior settings are also persisted to a marker file so a crash/kill while
    connected does not leave Windows pointing at a dead 127.0.0.1 proxy
    (which looks exactly like "the VPN no longer connects"): the next launch
    restores them via restore_stale().
    """

    def __init__(self, marker_file: Path | None = None) -> None:
        self._active = False
        self._prev_enable: int | None = None
        self._prev_server: str | None = None
        self._prev_override: str | None = None
        if marker_file is None:
            try:
                from core.config import get_app_data_dir

                marker_file = get_app_data_dir() / "sysproxy_marker.json"
            except Exception:
                marker_file = None
        self._marker_file = marker_file

    def _write_marker(self, host: str, port: int) -> None:
        if not self._marker_file:
            return
        try:
            self._marker_file.write_text(
                json.dumps(
                    {
                        "proxy_server": f"{host}:{port}",
                        "prev_enable": self._prev_enable,
                        "prev_server": self._prev_server,
                        "prev_override": self._prev_override,
                    }
                ),
                encoding="utf-8",
            )
        except Exception:
            pass

    def _clear_marker(self) -> None:
        if self._marker_file:
            try:
                self._marker_file.unlink(missing_ok=True)
            except Exception:
                pass

    def restore_stale(self) -> bool:
        """Restore proxy settings left behind by a crashed previous run."""
        if winreg is None or not self._marker_file or not self._marker_file.is_file():
            return False
        try:
            marker = json.loads(self._marker_file.read_text(encoding="utf-8"))
        except Exception:
            self._clear_marker()
            return False
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                INTERNET_SETTINGS_KEY,
                0,
                winreg.KEY_READ | winreg.KEY_WRITE,
            ) as key:
                current = self._read_value(key, "ProxyServer")
                if current != marker.get("proxy_server"):
                    # User/app changed it since; do not clobber.
                    self._clear_marker()
                    return False
                self._prev_enable = marker.get("prev_enable")
                self._prev_server = marker.get("prev_server")
                self._prev_override = marker.get("prev_override")
                self._active = True
            self.disable()
            return True
        except Exception:
            return False

    @property
    def is_active(self) -> bool:
        return self._active

    def enable(self, host: str, port: int, bypass_local: bool = True) -> None:
        if winreg is None:
            raise OSError('Windows system proxy is not available on this platform')
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            INTERNET_SETTINGS_KEY,
            0,
            winreg.KEY_READ | winreg.KEY_WRITE,
        ) as key:
            if not self._active:
                self._prev_enable = self._read_value(key, "ProxyEnable")
                self._prev_server = self._read_value(key, "ProxyServer")
                self._prev_override = self._read_value(key, "ProxyOverride")
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, f"{host}:{port}")
            if bypass_local:
                winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, DEFAULT_BYPASS)
        self._active = True
        self._write_marker(host, port)
        _notify_wininet()

    def disable(self) -> None:
        if winreg is None or not self._active:
            return
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                INTERNET_SETTINGS_KEY,
                0,
                winreg.KEY_WRITE,
            ) as key:
                winreg.SetValueEx(
                    key,
                    "ProxyEnable",
                    0,
                    winreg.REG_DWORD,
                    int(self._prev_enable or 0),
                )
                if self._prev_server is None:
                    self._delete_value(key, "ProxyServer")
                else:
                    winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, str(self._prev_server))
                if self._prev_override is None:
                    self._delete_value(key, "ProxyOverride")
                else:
                    winreg.SetValueEx(
                        key, "ProxyOverride", 0, winreg.REG_SZ, str(self._prev_override)
                    )
        finally:
            self._active = False
            self._prev_enable = None
            self._prev_server = None
            self._prev_override = None
            self._clear_marker()
            _notify_wininet()

    @staticmethod
    def _read_value(key, name: str):
        try:
            val, _ = winreg.QueryValueEx(key, name)
            return val
        except FileNotFoundError:
            return None

    @staticmethod
    def _delete_value(key, name: str) -> None:
        try:
            winreg.DeleteValue(key, name)
        except FileNotFoundError:
            pass
