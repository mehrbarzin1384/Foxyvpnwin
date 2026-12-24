"""Build standalone FoxyVPN.exe with bundled sing-box.exe using PyInstaller."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
SINGBOX = BASE / "bin" / "sing-box.exe"


def main() -> None:
    if not SINGBOX.is_file():
        raise SystemExit(f"Missing {SINGBOX}. Download sing-box.exe first.")

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--windowed",
        "--name",
        "FoxyVPN",
        "--add-binary",
        f"{SINGBOX};bin",
        "--paths",
        str(BASE),
        "--distpath",
        str(BASE / "dist"),
        "--workpath",
        str(BASE / "build"),
        "--specpath",
        str(BASE),
        str(BASE / "main.py"),
    ]
    print("Running:", " ".join(cmd))
    subprocess.check_call(cmd)
    print("\nBuild complete! Executable:", BASE / "dist" / "FoxyVPN" / "FoxyVPN.exe")


if __name__ == "__main__":
    main()
