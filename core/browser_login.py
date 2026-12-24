from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

import requests

from core.config import get_app_data_dir

HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)

LOGIN_URL = "https://accounts.firefox.com/signin"


def _find_chromium_browser() -> str | None:
    candidates = [
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft"
        / "Edge"
        / "Application"
        / "msedge.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        / "Microsoft"
        / "Edge"
        / "Application"
        / "msedge.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        / "Google"
        / "Chrome"
        / "Application"
        / "chrome.exe",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Google"
        / "Chrome"
        / "Application"
        / "chrome.exe",
        Path(os.environ.get("LOCALAPPDATA", ""))
        / "Google"
        / "Chrome"
        / "Application"
        / "chrome.exe",
    ]
    for p in candidates:
        if p.is_file():
            return str(p)
    return None


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _SimpleWSClient:
    """Minimal RFC 6455 WebSocket client over stdlib socket for local CDP."""

    def __init__(self, ws_url: str, timeout: float = 4.0) -> None:
        parsed = urlsplit(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")

        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))

        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("WebSocket handshake closed")
            buf += chunk
        header = buf.split(b"\r\n\r\n", 1)[0].decode("latin1")
        if " 101 " not in header.splitlines()[0]:
            raise ConnectionError(f"WebSocket upgrade failed: {header.splitlines()[0]}")
        self._leftover = buf.split(b"\r\n\r\n", 1)[1]

    def _recv_exact(self, n: int) -> bytes:
        out = bytearray()
        if self._leftover:
            take = min(n, len(self._leftover))
            out.extend(self._leftover[:take])
            self._leftover = self._leftover[take:]
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise ConnectionError("WebSocket closed")
            out.extend(chunk)
        return bytes(out)

    def send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv_text(self) -> str:
        while True:
            b1, b2 = self._recv_exact(2)
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if masked else b""
            data = self._recv_exact(length)
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                raise ConnectionError("WebSocket closed by peer")
            if opcode == 0x9:  # ping -> pong
                self.sock.sendall(bytes([0x8A, 0x80]) + os.urandom(4))
                continue
            if opcode == 0x1:
                return data.decode("utf-8", errors="replace")

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


_EXTRACT_TOKEN_JS = r"""
(() => {
  try {
    const raw = localStorage.getItem('__fxa_storage.accounts');
    if (raw) {
      const obj = JSON.parse(raw);
      for (const acc of Object.values(obj || {})) {
        if (acc && typeof acc.sessionToken === 'string' && /^[0-9a-f]{64}$/i.test(acc.sessionToken)) {
          return acc.sessionToken.toLowerCase();
        }
      }
    }
    const direct = localStorage.getItem('__fxa_storage.currentAccountUid');
    if (direct && raw) {
      const obj = JSON.parse(raw);
      const cur = obj[direct];
      if (cur && typeof cur.sessionToken === 'string' && /^[0-9a-f]{64}$/i.test(cur.sessionToken)) {
        return cur.sessionToken.toLowerCase();
      }
    }
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      const v = localStorage.getItem(k) || '';
      const m = v.match(/"sessionToken"\s*:\s*"([0-9a-f]{64})"/i);
      if (m) return m[1].toLowerCase();
    }
  } catch (e) {}
  return '';
})()
"""


def _cdp_eval(ws_url: str, expression: str) -> str:
    ws = _SimpleWSClient(ws_url, timeout=3.0)
    try:
        msg_id = 1
        ws.send_text(
            json.dumps(
                {
                    "id": msg_id,
                    "method": "Runtime.evaluate",
                    "params": {"expression": expression, "returnByValue": True},
                }
            )
        )
        for _ in range(10):
            resp = json.loads(ws.recv_text())
            if resp.get("id") == msg_id:
                result = (resp.get("result") or {}).get("result") or {}
                val = result.get("value")
                return str(val).strip() if val else ""
        return ""
    finally:
        ws.close()


def run_auto_browser_login(
    login_url: str = LOGIN_URL,
    on_status: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    timeout_seconds: int = 300,
) -> str:
    """
    Opens a dedicated Edge/Chrome login popup to Mozilla Accounts,
    automatically detects the verified sessionToken after sign-in,
    closes the popup, and returns the 64-char hex sessionToken.
    """
    browser = _find_chromium_browser()
    if not browser:
        raise RuntimeError(
            "Microsoft Edge or Google Chrome is required for automatic sign-in."
        )

    # Never use fx_desktop_v3 in a standalone Chromium window (it hangs waiting for WebChannel)
    if not login_url or "fx_desktop_v3" in login_url:
        login_url = LOGIN_URL

    port = _pick_free_port()
    profile_dir = get_app_data_dir() / f"login_profile_{port}"
    profile_dir.mkdir(parents=True, exist_ok=True)

    args = [
        browser,
        f"--user-data-dir={profile_dir}",
        f"--remote-debugging-port={port}",
        "--remote-debugging-address=127.0.0.1",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--window-size=480,720",
        f"--app={login_url}",
    ]

    if on_status:
        on_status("Opening Firefox sign-in window…")

    proc = subprocess.Popen(
        args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    deadline = time.time() + timeout_seconds
    try:
        while time.time() < deadline:
            if cancel_event and cancel_event.is_set():
                raise RuntimeError("Sign-in cancelled.")
            if proc.poll() is not None:
                raise RuntimeError("Sign-in window was closed before completing login.")

            try:
                resp = requests.get(f"http://127.0.0.1:{port}/json/list", timeout=1.5)
                if resp.status_code == 200:
                    targets = resp.json()
                    for t in targets:
                        if t.get("type") != "page":
                            continue
                        url = str(t.get("url") or "")
                        ws_url = str(t.get("webSocketDebuggerUrl") or "")
                        if "accounts.firefox.com" in url and ws_url:
                            if on_status:
                                on_status("Waiting for you to finish signing in…")
                            try:
                                token = _cdp_eval(ws_url, _EXTRACT_TOKEN_JS)
                            except Exception:
                                token = ""
                            if token and HEX64_RE.match(token):
                                if on_status:
                                    on_status("Login detected! Syncing account…")
                                return token.lower()
            except Exception:
                pass

            time.sleep(1.2)

        raise RuntimeError("Sign-in timed out. Please try again.")
    finally:
        try:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        # Clean up temporary login profile in background (Windows may hold locks briefly)
        def _cleanup(path: Path) -> None:
            for _ in range(5):
                try:
                    if path.exists():
                        shutil.rmtree(path, ignore_errors=True)
                    break
                except Exception:
                    time.sleep(0.5)

        threading.Thread(target=_cleanup, args=(profile_dir,), daemon=True).start()
