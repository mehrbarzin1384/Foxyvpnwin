from __future__ import annotations

import base64
import ctypes
import sys

try:
    import ctypes.wintypes as _wintypes
except Exception:  # non-Windows (Linux CI / smoke tests)
    _wintypes = None  # type: ignore[assignment]
import json
import threading
import time
from dataclasses import asdict, dataclass

from core.config import get_app_data_dir


if _wintypes is not None:
    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", _wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]
else:  # placeholder so the module imports on non-Windows; DPAPI calls raise
    class _DATA_BLOB:  # type: ignore[no-redef]
        def __init__(self, *args):
            raise OSError("Windows DPAPI is not available on this platform")


def _dpapi_protect(data: bytes) -> bytes:
    if sys.platform != 'win32':
        raise OSError('Windows DPAPI is not available on this platform')
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob = _DATA_BLOB(len(data), ctypes.create_string_buffer(data, len(data)))
    out_blob = _DATA_BLOB()
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob), "FoxyVPN", None, None, None, 0, ctypes.byref(out_blob)
    ):
        raise OSError("CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(data: bytes) -> bytes:
    if sys.platform != 'win32':
        raise OSError('Windows DPAPI is not available on this platform')
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob = _DATA_BLOB(len(data), ctypes.create_string_buffer(data, len(data)))
    out_blob = _DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)
    ):
        raise OSError("CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


@dataclass
class RuntimeAuth:
    access_token: str
    refresh_token: str | None = None
    expires_at_epoch_seconds: int = 0

    def is_access_token_valid(self, skew_seconds: int = 120) -> bool:
        if not self.access_token:
            return False
        if self.expires_at_epoch_seconds <= 0:
            return True
        return (self.expires_at_epoch_seconds - int(time.time())) > skew_seconds


class TokenStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._file = get_app_data_dir() / "auth.dat"
        self.session_epoch = 0

    def save(self, auth: RuntimeAuth) -> None:
        payload = json.dumps(asdict(auth)).encode("utf-8")
        try:
            encrypted = _dpapi_protect(payload)
            wrapped = json.dumps({"dpapi": base64.b64encode(encrypted).decode("ascii")})
        except Exception:
            wrapped = json.dumps({"plain": base64.b64encode(payload).decode("ascii")})
        with self._lock:
            tmp = self._file.with_suffix(".tmp")
            tmp.write_text(wrapped, encoding="utf-8")
            tmp.replace(self._file)

    def load(self) -> RuntimeAuth | None:
        with self._lock:
            if not self._file.is_file():
                return None
            try:
                wrapped = json.loads(self._file.read_text(encoding="utf-8"))
                if "dpapi" in wrapped:
                    raw = _dpapi_unprotect(base64.b64decode(wrapped["dpapi"]))
                elif "plain" in wrapped:
                    raw = base64.b64decode(wrapped["plain"])
                else:
                    return None
                data = json.loads(raw.decode("utf-8"))
                token = str(data.get("access_token") or "").strip()
                if not token:
                    return None
                return RuntimeAuth(
                    access_token=token,
                    refresh_token=data.get("refresh_token") or None,
                    expires_at_epoch_seconds=int(data.get("expires_at_epoch_seconds") or 0),
                )
            except Exception:
                return None

    def clear(self) -> None:
        with self._lock:
            self.session_epoch += 1
            if self._file.is_file():
                try:
                    self._file.unlink()
                except Exception:
                    pass
