"""Build FoxyVPN.exe with PyInstaller (bundled sing-box.exe + fox logo).

Usage:
    python build_exe.py             # onedir build  -> dist/FoxyVPN/FoxyVPN.exe
    python build_exe.py --portable  # onefile build -> dist/FoxyVPN_Portable.exe

Requires bin/sing-box.exe (official sing-box Windows binary) and, for the
logo, Pillow:  pip install -r requirements.txt pyinstaller pillow
The logo is generated from code (tools/make_logo.py) if assets/ is missing,
so no binary assets are committed to git.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
SINGBOX = BASE / "bin" / "sing-box.exe"
LOGO_PNG = BASE / "assets" / "logo.png"
LOGO_ICO = BASE / "assets" / "logo.ico"


def ensure_logo() -> None:
    if LOGO_PNG.is_file() and LOGO_ICO.is_file():
        return
    print("Generating logo assets via tools/make_logo.py ...")
    subprocess.check_call([sys.executable, str(BASE / "tools" / "make_logo.py")])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--portable",
        action="store_true",
        help="build a single portable FoxyVPN_Portable.exe (onefile)",
    )
    args = parser.parse_args()

    if not SINGBOX.is_file():
        raise SystemExit(
            f"Missing {SINGBOX}. Download the official sing-box Windows "
            "release (v1.14.11) and place sing-box.exe in bin/ first."
        )
    ensure_logo()

    sep = os.pathsep  # ';' on Windows, ':' elsewhere (PyInstaller syntax)
    name = "FoxyVPN_Portable" if args.portable else "FoxyVPN"
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--windowed",
        "--name", name,
        "--icon", str(LOGO_ICO),
        "--add-binary", f"{SINGBOX}{sep}bin",
        "--add-data", f"{LOGO_PNG}{sep}assets",
        "--paths", str(BASE),
        "--distpath", str(BASE / "dist"),
        "--workpath", str(BASE / "build"),
        "--specpath", str(BASE),
    ]
    cronet = BASE / "bin" / "libcronet.dll"
    if cronet.is_file():  # shipped next to sing-box.exe in the official zip
        cmd += ["--add-binary", f"{cronet}{sep}bin"]
    if args.portable:
        cmd.append("--onefile")
    cmd.append(str(BASE / "main.py"))

    print("Running:", " ".join(cmd))
    subprocess.check_call(cmd)
    out = (
        BASE / "dist" / "FoxyVPN_Portable.exe"
        if args.portable
        else BASE / "dist" / "FoxyVPN" / "FoxyVPN.exe"
    )
    print("\nBuild complete! Executable:", out)


if __name__ == "__main__":
    main()
