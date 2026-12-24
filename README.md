# FoxyVPN for Windows

An unofficial, lightweight Windows desktop client for Mozilla's Firefox VPN service, powered by the official [`sing-box`](https://github.com/SagerNet/sing-box) (`v1.14.11`).

FoxyVPN lets you route Windows traffic through Firefox VPN without installing the official Mozilla VPN app. It signs in with your Firefox Account, fetches the Mozilla VPN server list, and connects via **System Proxy**, **Local SOCKS5/HTTP Proxy**, or **Full VPN (TUN)** mode.

## Features

- **One-click System Proxy Mode** — no Administrator privileges required; sets the Windows WinINet proxy automatically and restores it on exit.
- **Local SOCKS5 / HTTP Proxy Only Mode** — `127.0.0.1:10808` (configurable port).
- **Full VPN (TUN) Mode** — system-wide tunneling; requires running as Administrator.
- **Firefox Account Sign-In** — via `sessionToken` (auto-captured from Firefox) or a direct Firefox VPN OAuth access token.
- **Windows DPAPI Encrypted Token Storage** — tokens are stored encrypted at `%APPDATA%\FoxyVPN\auth.dat`.
- **Automatic Proxy Pass Renewal** and **Quota Display** — tracks remaining Firefox VPN data quota.
- **Mozilla Remote Settings Server List** — Country/City picker with TCP latency ping.
- **Censorship Resistance** — uTLS fingerprinting, TLS Fragment (`record` / `packet` / `combined`), Custom Edge IP/Host, Custom SNI, DoH DNS, LAN bypass.
- **Live Traffic Monitor & Exit IP Check** — upload/download speeds and verified exit IP.

## Screenshots

*(Add screenshots of the Connect / Account / Settings tabs here.)*

## Quick Start

### 1. Get the executable

**Option A — Portable single-file (recommended for sharing):**
Download the latest `FoxyVPN_Portable.exe` from the [Releases](https://github.com/mehrbarzin1384/Foxyvpnwin/releases) page and run it. This is a **single self-contained file** — no Python, no installation, no extra files needed. `sing-box` is bundled inside it.

**Option B — Pre-built folder:**
Download the latest `FoxyVPN.exe` from the [Releases](https://github.com/mehrbarzin1384/Foxyvpnwin/releases) page and run it (keep the `_internal` folder next to it).

**Option C — Build from source:**
```powershell
# Clone the repo
git clone https://github.com/mehrbarzin1384/Foxyvpnwin.git
cd Foxyvpnwin

# Install Python dependencies
pip install -r requirements.txt   # (if a requirements file is added)

# Download sing-box.exe (official binary) and place it in bin\sing-box.exe, then:
python build_exe.py
```
This packages `dist\FoxyVPN\FoxyVPN.exe` with the bundled `bin\sing-box.exe`.

To build the **portable single-file** executable instead:
```powershell
python -m PyInstaller --noconfirm --onefile --windowed --name FoxyVPN_Portable ^
  --add-binary "bin\sing-box.exe;bin" --paths "." --distpath Portable ^
  --workpath build_portable --specpath "." main.py
```
This produces `Portable\FoxyVPN_Portable.exe`.

> ⚠️ `bin\sing-box.exe` is **not** included in this repository (binary). Download the official `sing-box` Windows executable and place it at `bin\sing-box.exe` before building or running from source.

### 2. Sign in to your Firefox Account

1. Launch `FoxyVPN.exe` (or `python main.py`).
2. Go to the **Account** tab.
3. Click **Sign in with Firefox (Auto Sync)** — this opens the Firefox sign-in window.
4. After signing in, open Firefox DevTools (`F12`) → **Application** → **Local Storage** → `accounts.firefox.com` → copy the `sessionToken` (64 hex characters).
5. Paste it into FoxyVPN and click **Verify & Sign In with Session Token**.
   - Alternatively, paste an existing Firefox VPN OAuth access token directly in **Or Use Direct Access Token**.

### 3. Connect

1. Go to the **Connect** tab.
2. Choose a **Country / City** (click **Ping** to check latency).
3. Choose a **Connection Mode**:
   - *System Proxy (Recommended, no Admin)*
   - *Local SOCKS5/HTTP Proxy Only*
   - *Full VPN — TUN Mode (Requires Admin)*
4. Click the big power button to connect.

Your system traffic is now routed through Firefox VPN. Check the **Logs** tab for connection details and the **Exit IP** field to verify your virtual location.

## Project Structure

```
Foxyvpnwin/
├── main.py                  # Application entry point (Tkinter UI)
├── build_exe.py             # PyInstaller build script for standalone .exe
├── FoxyVPN.spec             # PyInstaller spec file
├── README.md                # This file
├── bin/
│   └── sing-box.exe         # Official sing-box binary (NOT in repo; download separately)
├── core/                    # Backend logic
│   ├── __init__.py
│   ├── config.py            # App settings, remote config, endpoints
│   ├── fxa.py               # Firefox Accounts OAuth / sessionToken auth (Hawk)
│   ├── guardian.py          # Firefox VPN proxy pass / quota
│   ├── servers.py           # Mozilla VPN server list, cities, TCP ping
│   ├── singbox.py           # sing-box process runner
│   ├── storage.py           # DPAPI-encrypted token storage
│   ├── sysproxy.py          # Windows WinINet system proxy controller
│   └── browser_login.py     # Automated Firefox sign-in browser helper
├── ui/
│   ├── __init__.py
│   └── app.py               # Tkinter dark-theme UI (Connect, Account, Settings, Logs)
└── dist/                    # Built output (gitignored)
```

## Requirements

- Windows 10 / 11
- Python 3.9+ (for running from source)
- `sing-box` official Windows executable (`bin\sing-box.exe`)
- Python packages: `requests`, `pyinstaller` (for building)

## Security & Privacy

- This is an **unofficial, community-maintained** client. It is not affiliated with Mozilla or Firefox VPN.
- Your Firefox session/access token is encrypted with Windows DPAPI and stored locally at `%APPDATA%\FoxyVPN\auth.dat`. It is never uploaded to any third party.
- Review the source in `core/fxa.py` if you want to verify how authentication works.

## Disclaimer

Use at your own risk. This project is not endorsed by Mozilla. Firefox VPN terms of service apply. The author is not responsible for any account issues, data usage, or connectivity problems.

## License

MIT License. See `LICENSE` for details (add a `LICENSE` file if you want one).
