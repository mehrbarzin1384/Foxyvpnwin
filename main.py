from __future__ import annotations

import atexit
import os
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def _resource_path(*parts: str) -> Path:
    """Path to a bundled resource (PyInstaller onefile extracts to _MEIPASS)."""
    base = Path(getattr(sys, "_MEIPASS", ROOT_DIR))
    return base.joinpath(*parts)


def _emit(lines: list[str]) -> None:
    text = "\n".join(lines)
    try:
        print(text, flush=True)
    except Exception:
        pass
    # A --windowed exe has no console, so also leave a log CI/users can read.
    try:
        Path.cwd().joinpath("foxyvpn-smoke-test.log").write_text(
            text + "\n", encoding="utf-8"
        )
    except Exception:
        pass


def run_smoke_test() -> int:
    """Verify imports, bundled assets and the bundled sing-box binary.

    Strict when frozen (the shipped exe / CI): a missing or broken sing-box
    fails. From a dev checkout without bin/sing-box.exe it only reports.
    """
    lines: list[str] = []
    ok = True
    try:
        from core.config import APP_NAME, APP_VERSION
        from core.singbox import find_singbox_binary

        # Import every core module + UI module (no window is created).
        import core.browser_login  # noqa: F401
        import core.fxa  # noqa: F401
        import core.guardian  # noqa: F401
        import core.servers  # noqa: F401
        import core.storage  # noqa: F401
        import core.sysproxy  # noqa: F401
        import ui.app  # noqa: F401

        lines.append(f"{APP_NAME} {APP_VERSION} smoke test")
        lines.append("imports: OK")

        frozen = bool(getattr(sys, "frozen", False))
        strict = frozen or os.environ.get("FOXY_REQUIRE_SINGBOX") == "1"

        logo = _resource_path("assets", "logo.png")
        if logo.is_file():
            lines.append(f"logo asset: OK ({logo})")
        elif strict:
            ok = False
            lines.append(f"logo asset: MISSING ({logo})")
        else:
            lines.append("logo asset: not generated yet (run tools/make_logo.py)")

        binary = find_singbox_binary()
        if binary.is_file():
            lines.append(f"sing-box binary: {binary} ({binary.stat().st_size} bytes)")
            proc = subprocess.run(
                [str(binary), "version"],
                capture_output=True,
                text=True,
                timeout=20,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            first = (proc.stdout or proc.stderr or "").strip().splitlines()
            lines.append(f"sing-box version: {first[0] if first else '(no output)'}")
            if proc.returncode != 0:
                ok = False
                lines.append(f"sing-box version FAILED (exit {proc.returncode})")
        elif strict:
            ok = False
            lines.append(f"sing-box binary: MISSING ({binary})")
        else:
            lines.append(
                f"sing-box binary: not present at {binary} "
                "(dev checkout; download it before building)"
            )
    except Exception as exc:  # noqa: BLE001 - smoke test reports any failure
        ok = False
        lines.append(f"smoke test error: {type(exc).__name__}: {exc}")

    lines.append("SMOKE TEST PASSED" if ok else "SMOKE TEST FAILED")
    _emit(lines)
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--version" in args or "-V" in args:
        from core.config import APP_NAME, APP_VERSION

        _emit([f"{APP_NAME} {APP_VERSION}"])
        return 0
    if "--smoke-test" in args:
        return run_smoke_test()

    import tkinter as tk

    from ui.app import FoxyVpnApp

    root = tk.Tk()
    app = FoxyVpnApp(root)

    def cleanup() -> None:
        try:
            app.sysproxy.disable()
            app.runner.stop()
        except Exception:
            pass

    atexit.register(cleanup)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
