from __future__ import annotations

import ctypes
import sys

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
    """Safely enables/disables Windows WinINet system proxy and restores prior settings."""

    def __init__(self) -> None:
        self._active = False
        self._prev_enable: int | None = None
        self._prev_server: str | None = None
        self._prev_override: str | None = None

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
