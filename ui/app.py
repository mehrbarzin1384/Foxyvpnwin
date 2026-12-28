from __future__ import annotations

import ctypes
import math
import queue
import sys
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import messagebox, ttk

import requests

from core.browser_login import run_auto_browser_login
from core.config import APP_NAME, APP_VERSION, RemoteConfigManager, SettingsManager
from core.fxa import FxaAuthClient, FxaError
from core.guardian import GuardianClient, GuardianError, QuotaExceededError, TokenInvalidError
from core.servers import (
    ProxyCandidate,
    ServerListClient,
    VpnCountry,
    candidates_for_city,
    fallback_candidates,
    tcp_ping_ms,
)
from core.singbox import SingBoxRunner
from core.storage import TokenStore
from core.sysproxy import SystemProxyController

# FoxyVPN "midnight fox" palette: deep violet surfaces, fox-orange accents.
BG = "#0F0E1A"
SURFACE = "#1A1828"
SURFACE_ALT = "#262238"
BORDER = "#383153"
TEXT = "#F6F3FF"
MUTED = "#A79FC4"
ACCENT = "#FF6A2A"
ACCENT_HOVER = "#FF8A4A"
ACCENT_DEEP = "#E04810"
PURPLE = "#7C4DFF"
PINK = "#FF7A9C"
CREAM = "#FFF1E0"
SUCCESS = "#2EE59D"
WARNING = "#FFB020"
DANGER = "#FF4D6D"


def _resource_path(*parts: str) -> Path:
    """Bundled asset path (PyInstaller onefile extracts to _MEIPASS)."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base.joinpath(*parts)


def _draw_fox_logo(canvas: tk.Canvas, size: int = 56) -> None:
    """Draw the geometric fox-head logo on a canvas (no image file needed).

    Mirrors tools/make_logo.py, which generates the .ico/.png used for the
    executable icon and header image when the bundled PNG is available.
    """
    u = size / 1024.0

    def poly(points, fill):
        canvas.create_polygon(
            [c * u for pt in points for c in pt], fill=fill, outline=""
        )

    # Rounded-square backdrop
    canvas.create_rectangle(0, 0, size, size, fill="#241840", outline="")
    # Ears
    poly([(238, 128), (452, 356), (272, 452)], ACCENT_DEEP)
    poly([(786, 128), (572, 356), (752, 452)], ACCENT_DEEP)
    poly([(292, 224), (408, 348), (322, 398)], PURPLE)
    poly([(732, 224), (616, 348), (702, 398)], PURPLE)
    # Face facets
    poly([(272, 392), (752, 392), (700, 612), (512, 892), (324, 612)], ACCENT)
    poly([(360, 372), (664, 372), (512, 560)], "#FF9E45")
    poly([(272, 392), (360, 372), (512, 560), (324, 612)], ACCENT_DEEP)
    poly([(752, 392), (664, 372), (512, 560), (700, 612)], ACCENT_DEEP)
    # Cream cheeks + nose bridge
    poly([(324, 612), (512, 560), (512, 892)], CREAM)
    poly([(700, 612), (512, 560), (512, 892)], "#F5D6B6")
    poly([(452, 548), (572, 548), (512, 768)], ACCENT)
    # Eyes + nose
    for ex, flip in ((404, 1), (620, -1)):
        poly(
            [(ex - 62 * flip, 512), (ex, 478), (ex + 62 * flip, 512), (ex, 540)],
            "#1A1226",
        )
    poly([(462, 756), (562, 756), (512, 824)], "#1A1226")


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _format_speed(bps: int) -> str:
    if bps < 1024:
        return f"{bps} B/s"
    if bps < 1024 * 1024:
        return f"{bps / 1024:.1f} KB/s"
    return f"{bps / (1024 * 1024):.2f} MB/s"


def _format_bytes(n: int | None) -> str:
    if n is None:
        return "—"
    if n < 1024 ** 2:
        return f"{n / 1024:.0f} KB"
    if n < 1024 ** 3:
        return f"{n / (1024 ** 2):.1f} MB"
    return f"{n / (1024 ** 3):.2f} GB"


class FoxyVpnApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"{APP_NAME} for Windows")
        self.root.geometry("470x800")
        self.root.minsize(440, 720)
        self.root.configure(bg=BG)

        # Core services
        self.remote_config = RemoteConfigManager()
        self.settings_mgr = SettingsManager()
        self.token_store = TokenStore()
        self.fxa = FxaAuthClient(self.remote_config, self.token_store)
        self.guardian = GuardianClient(self.remote_config)
        self.server_client = ServerListClient(self.remote_config)
        self.sysproxy = SystemProxyController()
        self.log_queue: queue.Queue[str] = queue.Queue()
        self.runner = SingBoxRunner(on_log=self._enqueue_log)

        # Runtime state
        self.countries: list[VpnCountry] = self.server_client.load_cached()
        self.state = "disconnected"  # disconnected | connecting | connected
        self._stop_event = threading.Event()
        self._renew_thread: threading.Thread | None = None
        self._traffic_thread: threading.Thread | None = None
        self._login_cancel = threading.Event()
        self._login_in_progress = False
        self._active_candidate: ProxyCandidate | None = None
        self._active_pass_exp: int | None = None
        self._quota_max: int | None = None
        self._quota_remaining: int | None = None
        self._exit_ip = "—"

        self._setup_styles()
        self._build_ui()
        self._refresh_account_badge()
        self._populate_countries()
        self._pump_log_queue()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        # Background bootstrap: refresh remote config & server list
        threading.Thread(target=self._bootstrap, daemon=True).start()

    def _setup_styles(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background=SURFACE,
            foreground=MUTED,
            padding=(14, 7),
            borderwidth=0,
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", SURFACE_ALT)],
            foreground=[("selected", ACCENT)],
        )
        style.configure(
            "Dark.TCombobox",
            fieldbackground=SURFACE_ALT,
            background=SURFACE_ALT,
            foreground=TEXT,
            arrowcolor=TEXT,
            bordercolor=BORDER,
            lightcolor=SURFACE_ALT,
            darkcolor=SURFACE_ALT,
            padding=5,
        )
        style.map(
            "Dark.TCombobox",
            fieldbackground=[("readonly", SURFACE_ALT)],
            foreground=[("readonly", TEXT)],
            selectbackground=[("readonly", SURFACE_ALT)],
            selectforeground=[("readonly", TEXT)],
        )
        style.configure(
            "Quota.Horizontal.TProgressbar",
            troughcolor=SURFACE_ALT,
            background=ACCENT,
            bordercolor=SURFACE_ALT,
            lightcolor=ACCENT,
            darkcolor=ACCENT,
        )

    def _build_ui(self) -> None:
        # Header with fox logo + orange→purple gradient stripe
        header = tk.Frame(self.root, bg=SURFACE, height=76)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        brand = tk.Frame(header, bg=SURFACE)
        brand.pack(side="left", padx=14, pady=9)

        self._logo_image = None
        logo_png = _resource_path("assets", "logo.png")
        if logo_png.is_file():
            try:
                img = tk.PhotoImage(file=str(logo_png))
                factor = max(1, img.width() // 56)
                self._logo_image = img.subsample(factor, factor)
                self.root.iconphoto(True, img.subsample(4, 4))
            except Exception:
                self._logo_image = None
        if self._logo_image is not None:
            tk.Label(brand, image=self._logo_image, bg=SURFACE).pack(
                side="left", padx=(0, 10)
            )
        else:
            logo_canvas = tk.Canvas(
                brand, width=56, height=56, bg=SURFACE, highlightthickness=0
            )
            logo_canvas.pack(side="left", padx=(0, 10))
            _draw_fox_logo(logo_canvas, 56)

        title_box = tk.Frame(brand, bg=SURFACE)
        title_box.pack(side="left")
        tk.Label(
            title_box, text="FoxyVPN", font=("Segoe UI", 17, "bold"), bg=SURFACE, fg=TEXT
        ).pack(anchor="w")
        tk.Label(
            title_box,
            text=f"Fast • Private • v{APP_VERSION}",
            font=("Segoe UI", 8),
            bg=SURFACE,
            fg=ACCENT,
        ).pack(anchor="w")

        stripe = tk.Canvas(self.root, height=3, bg=BG, highlightthickness=0)
        stripe.pack(fill="x", side="top")

        def _paint_stripe(event=None):
            stripe.delete("all")
            w = max(stripe.winfo_width(), 2)
            steps = 48
            c1 = (255, 106, 42)
            c2 = (124, 77, 255)
            for i in range(steps):
                t = i / steps
                col = "#%02x%02x%02x" % tuple(
                    int(c1[j] + (c2[j] - c1[j]) * t) for j in range(3)
                )
                stripe.create_rectangle(
                    w * i / steps, 0, w * (i + 1) / steps + 1, 3,
                    fill=col, outline="",
                )

        stripe.bind("<Configure>", _paint_stripe)

        self.account_badge = tk.Label(
            header,
            text="Not signed in",
            font=("Segoe UI", 8, "bold"),
            bg=SURFACE_ALT,
            fg=WARNING,
            padx=10,
            pady=4,
        )
        self.account_badge.pack(side="right", padx=16, pady=24)

        # Notebook tabs
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=(8, 10))

        self.tab_home = tk.Frame(self.notebook, bg=BG)
        self.tab_account = tk.Frame(self.notebook, bg=BG)
        self.tab_settings = tk.Frame(self.notebook, bg=BG)
        self.tab_logs = tk.Frame(self.notebook, bg=BG)

        self.notebook.add(self.tab_home, text="  ⚡ Connect  ")
        self.notebook.add(self.tab_account, text="  🦊 Account  ")
        self.notebook.add(self.tab_settings, text="  ⚙ Settings  ")
        self.notebook.add(self.tab_logs, text="  ☰ Logs  ")

        self._build_home_tab()
        self._build_account_tab()
        self._build_settings_tab()
        self._build_logs_tab()

    # ---------------- HOME TAB ----------------
    def _build_home_tab(self) -> None:
        tab = self.tab_home

        # Power button canvas
        self.power_canvas = tk.Canvas(
            tab, width=196, height=196, bg=BG, highlightthickness=0, cursor="hand2"
        )
        self.power_canvas.pack(pady=(18, 8))
        self.power_canvas.bind("<Button-1>", lambda _e: self._toggle_connection())
        self._draw_power_button()

        self.status_label = tk.Label(
            tab, text="Disconnected", font=("Segoe UI", 14, "bold"), bg=BG, fg=TEXT
        )
        self.status_label.pack()

        self.substatus_label = tk.Label(
            tab,
            text="Select a server and click Connect",
            font=("Segoe UI", 9),
            bg=BG,
            fg=MUTED,
        )
        self.substatus_label.pack(pady=(2, 14))

        # Stats row
        stats = tk.Frame(tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        stats.pack(fill="x", padx=14, pady=(0, 14))
        for i in range(3):
            stats.grid_columnconfigure(i, weight=1)

        self.lbl_up = self._stat_cell(stats, 0, "UPLOAD", "0 B/s")
        self.lbl_down = self._stat_cell(stats, 1, "DOWNLOAD", "0 B/s")
        self.lbl_ip = self._stat_cell(stats, 2, "EXIT IP", "—")

        # Location card
        loc_card = tk.Frame(tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        loc_card.pack(fill="x", padx=14, pady=(0, 12))

        loc_hdr = tk.Frame(loc_card, bg=SURFACE)
        loc_hdr.pack(fill="x", padx=12, pady=(10, 6))
        tk.Label(
            loc_hdr, text="SERVER LOCATION", font=("Segoe UI", 8, "bold"), bg=SURFACE, fg=MUTED
        ).pack(side="left")
        btn_refresh = tk.Button(
            loc_hdr,
            text="Refresh",
            font=("Segoe UI", 8),
            bg=SURFACE_ALT,
            fg=TEXT,
            activebackground=BORDER,
            activeforeground=TEXT,
            relief="flat",
            padx=8,
            pady=2,
            cursor="hand2",
            command=self._refresh_servers_async,
        )
        btn_refresh.pack(side="right")

        btn_ping = tk.Button(
            loc_hdr,
            text="Ping",
            font=("Segoe UI", 8),
            bg=SURFACE_ALT,
            fg=TEXT,
            activebackground=BORDER,
            activeforeground=TEXT,
            relief="flat",
            padx=8,
            pady=2,
            cursor="hand2",
            command=self._ping_selected_async,
        )
        btn_ping.pack(side="right", padx=(0, 6))

        form = tk.Frame(loc_card, bg=SURFACE)
        form.pack(fill="x", padx=12, pady=(0, 12))
        form.grid_columnconfigure(1, weight=1)

        tk.Label(form, text="Country", font=("Segoe UI", 9), bg=SURFACE, fg=MUTED).grid(
            row=0, column=0, sticky="w", pady=4, padx=(0, 10)
        )
        self.country_var = tk.StringVar()
        self.country_combo = ttk.Combobox(
            form, textvariable=self.country_var, state="readonly", style="Dark.TCombobox"
        )
        self.country_combo.grid(row=0, column=1, sticky="ew", pady=4)
        self.country_combo.bind("<<ComboboxSelected>>", self._on_country_selected)

        tk.Label(form, text="City", font=("Segoe UI", 9), bg=SURFACE, fg=MUTED).grid(
            row=1, column=0, sticky="w", pady=4, padx=(0, 10)
        )
        self.city_var = tk.StringVar()
        self.city_combo = ttk.Combobox(
            form, textvariable=self.city_var, state="readonly", style="Dark.TCombobox"
        )
        self.city_combo.grid(row=1, column=1, sticky="ew", pady=4)
        self.city_combo.bind("<<ComboboxSelected>>", self._on_city_selected)

        self.ping_label = tk.Label(
            loc_card, text="Latency: —", font=("Segoe UI", 8), bg=SURFACE, fg=MUTED
        )
        self.ping_label.pack(anchor="w", padx=12, pady=(0, 8))

        # Mode selector card
        mode_card = tk.Frame(tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        mode_card.pack(fill="x", padx=14, pady=(0, 10))
        tk.Label(
            mode_card, text="CONNECTION MODE", font=("Segoe UI", 8, "bold"), bg=SURFACE, fg=MUTED
        ).pack(anchor="w", padx=12, pady=(10, 4))

        self.mode_var = tk.StringVar(value=self.settings_mgr.settings.mode)
        modes = [
            ("System Proxy (Recommended, no Admin)", "system_proxy"),
            ("Local SOCKS5/HTTP Proxy Only", "proxy_only"),
            ("Full VPN — TUN Mode (Requires Admin)", "tun"),
        ]
        for label, val in modes:
            rb = tk.Radiobutton(
                mode_card,
                text=label,
                value=val,
                variable=self.mode_var,
                font=("Segoe UI", 9),
                bg=SURFACE,
                fg=TEXT,
                selectcolor=SURFACE_ALT,
                activebackground=SURFACE,
                activeforeground=TEXT,
                highlightthickness=0,
                command=self._save_quick_mode,
            )
            rb.pack(anchor="w", padx=12, pady=2)

        self.proxy_hint = tk.Label(
            mode_card,
            text=f"Local listener: {self.settings_mgr.settings.socks_bind_address}:{self.settings_mgr.settings.socks_port}",
            font=("Segoe UI", 8),
            bg=SURFACE,
            fg=MUTED,
        )
        self.proxy_hint.pack(anchor="w", padx=12, pady=(4, 10))

        # Admin status hint
        admin_text = "Running as Administrator (TUN supported)" if _is_admin() else "Standard user (System Proxy & Local Proxy ready)"
        tk.Label(
            tab, text=admin_text, font=("Segoe UI", 8), bg=BG, fg=MUTED
        ).pack(pady=(2, 0))

    def _stat_cell(self, parent: tk.Frame, col: int, title: str, value: str) -> tk.Label:
        cell = tk.Frame(parent, bg=SURFACE)
        cell.grid(row=0, column=col, sticky="ew", pady=10, padx=6)
        tk.Label(cell, text=title, font=("Segoe UI", 7, "bold"), bg=SURFACE, fg=MUTED).pack()
        val_lbl = tk.Label(cell, text=value, font=("Segoe UI", 10, "bold"), bg=SURFACE, fg=TEXT)
        val_lbl.pack(pady=(2, 0))
        return val_lbl

    def _draw_power_button(self) -> None:
        c = self.power_canvas
        c.delete("all")
        if self.state == "connected":
            ring_color = SUCCESS
            glow_color = "#133222"
            btn_color = "#1A3B2A"
            icon_color = SUCCESS
        elif self.state == "connecting":
            ring_color = WARNING
            glow_color = "#332812"
            btn_color = "#3A2D14"
            icon_color = WARNING
        else:
            ring_color = ACCENT
            glow_color = "#2C1B16"
            btn_color = SURFACE
            icon_color = ACCENT

        cx = cy = 98
        # Layered glow rings + tick marks around the button
        c.create_oval(4, 4, 192, 192, fill=glow_color, outline="")
        c.create_oval(16, 16, 180, 180, outline=ring_color, width=1)
        for deg in range(0, 360, 15):
            rad = math.radians(deg)
            r1, r2 = (86, 92) if deg % 90 else (82, 92)
            c.create_line(
                cx + r1 * math.cos(rad), cy + r1 * math.sin(rad),
                cx + r2 * math.cos(rad), cy + r2 * math.sin(rad),
                fill=ring_color, width=2,
            )
        c.create_oval(28, 28, 168, 168, fill=btn_color, outline=ring_color, width=4)
        c.create_oval(40, 40, 156, 156, outline=BORDER, width=1)
        # Power symbol arc + vertical bar
        c.create_arc(64, 64, 132, 132, start=125, extent=290, style="arc", outline=icon_color, width=6)
        c.create_line(98, 54, 98, 96, fill=icon_color, width=6, capstyle="round")

    # ---------------- ACCOUNT TAB ----------------
    def _build_account_tab(self) -> None:
        tab = self.tab_account

        card = tk.Frame(tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill="x", padx=14, pady=14)

        tk.Label(
            card, text="FIREFOX ACCOUNT", font=("Segoe UI", 8, "bold"), bg=SURFACE, fg=MUTED
        ).pack(anchor="w", padx=12, pady=(12, 4))

        self.acc_status_lbl = tk.Label(
            card, text="Not signed in", font=("Segoe UI", 11, "bold"), bg=SURFACE, fg=TEXT
        )
        self.acc_status_lbl.pack(anchor="w", padx=12)

        self.quota_lbl = tk.Label(
            card, text="Quota: —", font=("Segoe UI", 9), bg=SURFACE, fg=MUTED
        )
        self.quota_lbl.pack(anchor="w", padx=12, pady=(4, 4))

        self.quota_bar = ttk.Progressbar(
            card, style="Quota.Horizontal.TProgressbar", maximum=100, value=0
        )
        self.quota_bar.pack(fill="x", padx=12, pady=(0, 10))

        btn_row = tk.Frame(card, bg=SURFACE)
        btn_row.pack(fill="x", padx=12, pady=(0, 12))

        self.btn_auto_login = tk.Button(
            btn_row,
            text="Sign in with Firefox (Auto Sync)",
            font=("Segoe UI", 9, "bold"),
            bg=ACCENT,
            fg="#FFFFFF",
            activebackground=ACCENT_HOVER,
            activeforeground="#FFFFFF",
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
            command=self._open_firefox_login,
        )
        self.btn_auto_login.pack(side="left")

        tk.Button(
            btn_row,
            text="Sign Out",
            font=("Segoe UI", 9),
            bg=SURFACE_ALT,
            fg=DANGER,
            activebackground=BORDER,
            activeforeground=DANGER,
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
            command=self._sign_out,
        ).pack(side="right")

        # Token import card
        login_card = tk.Frame(tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        login_card.pack(fill="x", padx=14, pady=(0, 12))

        tk.Label(
            login_card,
            text="MANUAL SESSION TOKEN (OPTIONAL FALLBACK)",
            font=("Segoe UI", 8, "bold"),
            bg=SURFACE,
            fg=MUTED,
        ).pack(anchor="w", padx=12, pady=(12, 4))

        tk.Label(
            login_card,
            text=(
                "Usually automatic sign-in above handles everything. "
                "If needed, paste a 64-char Firefox 'sessionToken' manually below:"
            ),
            font=("Segoe UI", 8),
            bg=SURFACE,
            fg=MUTED,
            wraplength=390,
            justify="left",
        ).pack(anchor="w", padx=12, pady=(0, 6))

        self.session_token_entry = tk.Entry(
            login_card,
            font=("Consolas", 9),
            bg=SURFACE_ALT,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
        )
        self.session_token_entry.pack(fill="x", padx=12, pady=(0, 8), ipady=5)

        tk.Button(
            login_card,
            text="Verify & Sign In with Session Token",
            font=("Segoe UI", 9, "bold"),
            bg=SURFACE_ALT,
            fg=TEXT,
            activebackground=BORDER,
            activeforeground=TEXT,
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
            command=self._login_with_session_token_async,
        ).pack(anchor="w", padx=12, pady=(0, 12))

        # Direct access token option
        direct_card = tk.Frame(tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        direct_card.pack(fill="x", padx=14, pady=(0, 12))

        tk.Label(
            direct_card,
            text="OR USE DIRECT ACCESS TOKEN",
            font=("Segoe UI", 8, "bold"),
            bg=SURFACE,
            fg=MUTED,
        ).pack(anchor="w", padx=12, pady=(12, 4))

        self.access_token_entry = tk.Entry(
            direct_card,
            font=("Consolas", 9),
            bg=SURFACE_ALT,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
            show="*",
        )
        self.access_token_entry.pack(fill="x", padx=12, pady=(0, 8), ipady=5)

        tk.Button(
            direct_card,
            text="Save Access Token",
            font=("Segoe UI", 9),
            bg=SURFACE_ALT,
            fg=TEXT,
            activebackground=BORDER,
            activeforeground=TEXT,
            relief="flat",
            padx=12,
            pady=5,
            cursor="hand2",
            command=self._save_direct_token,
        ).pack(anchor="w", padx=12, pady=(0, 12))

        self.auth_feedback_lbl = tk.Label(
            tab, text="", font=("Segoe UI", 8), bg=BG, fg=MUTED, wraplength=410, justify="left"
        )
        self.auth_feedback_lbl.pack(anchor="w", padx=16)

    # ---------------- SETTINGS TAB ----------------
    def _build_settings_tab(self) -> None:
        tab = self.tab_settings
        s = self.settings_mgr.settings

        card = tk.Frame(tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill="x", padx=14, pady=14)
        card.grid_columnconfigure(1, weight=1)

        def add_row(row: int, label: str, widget: tk.Widget) -> None:
            tk.Label(card, text=label, font=("Segoe UI", 9), bg=SURFACE, fg=MUTED).grid(
                row=row, column=0, sticky="w", padx=12, pady=6
            )
            widget.grid(row=row, column=1, sticky="ew", padx=12, pady=6)

        self.set_port_var = tk.StringVar(value=str(s.socks_port))
        add_row(0, "Local Proxy Port", self._dark_entry(card, self.set_port_var))

        self.set_ip_mode_var = tk.StringVar(value=s.ip_mode)
        add_row(
            1,
            "IP Mode",
            ttk.Combobox(
                card,
                textvariable=self.set_ip_mode_var,
                values=["prefer_ipv4", "dual", "ipv4_only", "ipv6_only"],
                state="readonly",
                style="Dark.TCombobox",
            ),
        )

        self.set_dns_var = tk.StringVar(value=s.dns_provider)
        add_row(
            2,
            "DNS Provider (DoH)",
            ttk.Combobox(
                card,
                textvariable=self.set_dns_var,
                values=["cloudflare", "google", "quad9", "system", "custom"],
                state="readonly",
                style="Dark.TCombobox",
            ),
        )

        self.set_custom_doh_var = tk.StringVar(value=s.custom_doh_url)
        add_row(3, "Custom DoH URL", self._dark_entry(card, self.set_custom_doh_var))

        self.set_utls_var = tk.StringVar(value=s.utls_fingerprint)
        add_row(
            4,
            "uTLS Fingerprint",
            ttk.Combobox(
                card,
                textvariable=self.set_utls_var,
                values=["firefox", "chrome", "safari", "edge", "random"],
                state="readonly",
                style="Dark.TCombobox",
            ),
        )

        self.set_frag_var = tk.StringVar(value=s.tls_fragment_mode)
        add_row(
            5,
            "TLS Fragment",
            ttk.Combobox(
                card,
                textvariable=self.set_frag_var,
                values=["off", "record", "packet", "combined"],
                state="readonly",
                style="Dark.TCombobox",
            ),
        )

        self.set_edge_var = tk.StringVar(value=s.custom_edge_address)
        add_row(6, "Custom Edge IP/Host", self._dark_entry(card, self.set_edge_var))

        self.set_sni_var = tk.StringVar(value=s.custom_sni)
        add_row(7, "Custom SNI", self._dark_entry(card, self.set_sni_var))

        self.set_bypass_lan_var = tk.BooleanVar(value=s.bypass_local_network)
        tk.Checkbutton(
            card,
            text="Bypass local network (LAN)",
            variable=self.set_bypass_lan_var,
            font=("Segoe UI", 9),
            bg=SURFACE,
            fg=TEXT,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=TEXT,
            highlightthickness=0,
        ).grid(row=8, column=0, columnspan=2, sticky="w", padx=12, pady=(4, 6))

        tk.Button(
            tab,
            text="Save Settings",
            font=("Segoe UI", 9, "bold"),
            bg=ACCENT,
            fg="#FFFFFF",
            activebackground=ACCENT_HOVER,
            activeforeground="#FFFFFF",
            relief="flat",
            padx=16,
            pady=7,
            cursor="hand2",
            command=self._save_settings,
        ).pack(anchor="e", padx=14, pady=(0, 8))

        self.settings_feedback_lbl = tk.Label(
            tab, text="", font=("Segoe UI", 8), bg=BG, fg=SUCCESS
        )
        self.settings_feedback_lbl.pack(anchor="e", padx=14)

    def _dark_entry(self, parent: tk.Widget, var: tk.StringVar) -> tk.Entry:
        return tk.Entry(
            parent,
            textvariable=var,
            font=("Segoe UI", 9),
            bg=SURFACE_ALT,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
        )

    # ---------------- LOGS TAB ----------------
    def _build_logs_tab(self) -> None:
        tab = self.tab_logs
        bar = tk.Frame(tab, bg=BG)
        bar.pack(fill="x", padx=12, pady=(10, 4))
        tk.Button(
            bar,
            text="Copy Logs",
            font=("Segoe UI", 8),
            bg=SURFACE_ALT,
            fg=TEXT,
            relief="flat",
            padx=10,
            pady=3,
            command=self._copy_logs,
        ).pack(side="left")
        tk.Button(
            bar,
            text="Clear",
            font=("Segoe UI", 8),
            bg=SURFACE_ALT,
            fg=TEXT,
            relief="flat",
            padx=10,
            pady=3,
            command=self._clear_logs,
        ).pack(side="left", padx=6)

        self.log_text = tk.Text(
            tab,
            bg=SURFACE,
            fg=TEXT,
            font=("Consolas", 8),
            relief="flat",
            wrap="word",
            state="disabled",
            padx=8,
            pady=8,
        )
        self.log_text.pack(fill="both", expand=True, padx=12, pady=(4, 12))

    # ---------------- LOGGING ----------------
    def _enqueue_log(self, line: str) -> None:
        ts = time.strftime("%H:%M:%S")
        self.log_queue.put(f"[{ts}] {line}")

    def _pump_log_queue(self) -> None:
        flushed = False
        while True:
            try:
                line = self.log_queue.get_nowait()
            except queue.Empty:
                break
            if not flushed:
                self.log_text.configure(state="normal")
                flushed = True
            self.log_text.insert("end", line + "\n")
        if flushed:
            self.log_text.see("end")
            self.log_text.configure(state="disabled")
        self.root.after(200, self._pump_log_queue)

    def _copy_logs(self) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(self.log_text.get("1.0", "end"))

    def _clear_logs(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    # ---------------- BOOTSTRAP / SERVERS ----------------
    def _bootstrap(self) -> None:
        self._enqueue_log("Starting FoxyVPN for Windows…")
        try:
            if self.sysproxy.restore_stale():
                self._enqueue_log(
                    "Restored Windows proxy settings left by a previous session."
                )
        except Exception:
            pass
        if self.remote_config.refresh():
            self._enqueue_log(f"Remote config updated (v{self.remote_config.current.version}).")
        if not self.countries or not self.server_client.has_fresh_cache():
            self._refresh_servers()
        if self.token_store.load():
            self._refresh_quota()

    def _refresh_servers_async(self) -> None:
        threading.Thread(target=self._refresh_servers, daemon=True).start()

    def _refresh_servers(self) -> None:
        try:
            self._enqueue_log("Fetching Mozilla VPN server list…")
            self.countries = self.server_client.fetch_countries()
            self._enqueue_log(f"Loaded {len(self.countries)} countries.")
            self.root.after(0, self._populate_countries)
        except Exception as exc:
            self._enqueue_log(f"Server list refresh failed: {exc}")

    def _populate_countries(self) -> None:
        if not self.countries:
            self.country_combo["values"] = ["(No servers loaded)"]
            self.country_var.set("(No servers loaded)")
            self.city_combo["values"] = []
            self.city_var.set("")
            return
        labels = [f"{c.name} ({c.code})" for c in self.countries]
        self.country_combo["values"] = labels
        target_cc = self.settings_mgr.settings.selected_country_code.upper()
        chosen = next((c for c in self.countries if c.code == target_cc), self.countries[0])
        self.country_var.set(f"{chosen.name} ({chosen.code})")
        self._populate_cities(chosen)

    def _selected_country(self) -> VpnCountry | None:
        txt = self.country_var.get()
        if "(" in txt and txt.endswith(")"):
            code = txt.rsplit("(", 1)[-1].rstrip(")").upper()
            return next((c for c in self.countries if c.code == code), None)
        return self.countries[0] if self.countries else None

    def _populate_cities(self, country: VpnCountry) -> None:
        labels = ["Auto (Any City)"] + [f"{c.name} ({c.code})" for c in country.cities]
        self.city_combo["values"] = labels
        target_city = self.settings_mgr.settings.selected_city_code.upper()
        if target_city:
            match = next((c for c in country.cities if c.code == target_city), None)
            if match:
                self.city_var.set(f"{match.name} ({match.code})")
                return
        self.city_var.set("Auto (Any City)")

    def _on_country_selected(self, _e=None) -> None:
        c = self._selected_country()
        if not c:
            return
        self.settings_mgr.settings.selected_country_code = c.code
        self.settings_mgr.settings.selected_city_code = ""
        self.settings_mgr.save()
        self._populate_cities(c)

    def _on_city_selected(self, _e=None) -> None:
        txt = self.city_var.get()
        if "(" in txt and txt.endswith(")"):
            self.settings_mgr.settings.selected_city_code = txt.rsplit("(", 1)[-1].rstrip(")").upper()
        else:
            self.settings_mgr.settings.selected_city_code = ""
        self.settings_mgr.save()

    def _selected_candidate(self) -> ProxyCandidate | None:
        c = self._selected_country()
        if not c:
            return None
        cands = candidates_for_city(
            self.countries, c.code, self.settings_mgr.settings.selected_city_code
        )
        return cands[0] if cands else None

    def _ping_selected_async(self) -> None:
        cand = self._selected_candidate()
        if not cand:
            self.ping_label.configure(text="Latency: no server")
            return
        self.ping_label.configure(text="Latency: testing…")

        def worker() -> None:
            ms = tcp_ping_ms(cand.host, cand.port)
            text = f"Latency: {ms} ms ({cand.host})" if ms is not None else "Latency: unreachable"
            self.root.after(0, lambda: self.ping_label.configure(text=text))

        threading.Thread(target=worker, daemon=True).start()

    # ---------------- ACCOUNT ----------------
    def _refresh_account_badge(self) -> None:
        auth = self.token_store.load()
        if auth:
            self.account_badge.configure(text="Signed in", fg=SUCCESS)
            self.acc_status_lbl.configure(text="Signed in to Firefox Account", fg=SUCCESS)
        else:
            self.account_badge.configure(text="Not signed in", fg=WARNING)
            self.acc_status_lbl.configure(text="Not signed in", fg=WARNING)
            self.quota_lbl.configure(text="Quota: —")
            self.quota_bar["value"] = 0

    def _open_firefox_login(self) -> None:
        if self._login_in_progress:
            return
        self._login_in_progress = True
        self._login_cancel.clear()
        self.btn_auto_login.configure(state="disabled", text="Waiting for sign-in…")
        self.auth_feedback_lbl.configure(text="Opening Firefox sign-in window…", fg=MUTED)

        def set_fb(msg: str, color: str = MUTED) -> None:
            self.root.after(0, lambda: self.auth_feedback_lbl.configure(text=msg, fg=color))

        def finish_btn() -> None:
            self._login_in_progress = False
            self.btn_auto_login.configure(state="normal", text="Sign in with Firefox (Auto Sync)")

        def worker() -> None:
            try:
                session_token = run_auto_browser_login(
                    login_url=self.fxa.get_login_url(),
                    on_status=lambda m: set_fb(m, MUTED),
                    cancel_event=self._login_cancel,
                )
                self._enqueue_log("Captured Firefox sessionToken automatically. Verifying…")
                self.fxa.complete_login(
                    session_token,
                    on_status=lambda m: set_fb(m, MUTED),
                )
                self._enqueue_log("Signed in & synced successfully with Firefox Account.")
                self.root.after(0, self._refresh_account_badge)
                set_fb("Signed in & synced automatically! You can now connect.", SUCCESS)
                self.root.after(0, lambda: self.notebook.select(self.tab_home))
                self._refresh_quota()
            except Exception as exc:
                self._enqueue_log(f"Auto sign-in failed: {exc}")
                set_fb(str(exc), DANGER)
            finally:
                self.root.after(0, finish_btn)

        threading.Thread(target=worker, daemon=True).start()

    def _login_with_session_token_async(self) -> None:
        raw = self.session_token_entry.get().strip()
        if not raw:
            self.auth_feedback_lbl.configure(text="Please paste your 64-char sessionToken.", fg=WARNING)
            return
        self.auth_feedback_lbl.configure(text="Verifying session…", fg=MUTED)

        def worker() -> None:
            try:
                self.fxa.complete_login(
                    raw,
                    on_status=lambda m: self.root.after(
                        0, lambda: self.auth_feedback_lbl.configure(text=m, fg=MUTED)
                    ),
                )
                self._enqueue_log("Signed in successfully with Firefox Account.")
                self.root.after(0, lambda: self.session_token_entry.delete(0, "end"))
                self.root.after(0, self._refresh_account_badge)
                self.root.after(
                    0,
                    lambda: self.auth_feedback_lbl.configure(
                        text="Signed in! You can now connect.", fg=SUCCESS
                    ),
                )
                self._refresh_quota()
            except FxaError as exc:
                msg = str(exc)
                self._enqueue_log(f"Sign-in failed: {msg}")
                self.root.after(
                    0, lambda m=msg: self.auth_feedback_lbl.configure(text=m, fg=DANGER)
                )
            except Exception as exc:
                msg = str(exc)
                self._enqueue_log(f"Sign-in error: {msg}")
                self.root.after(
                    0, lambda m=msg: self.auth_feedback_lbl.configure(text=m, fg=DANGER)
                )

        threading.Thread(target=worker, daemon=True).start()

    def _save_direct_token(self) -> None:
        raw = self.access_token_entry.get().strip()
        try:
            self.fxa.save_direct_access_token(raw)
            self.access_token_entry.delete(0, "end")
            self._refresh_account_badge()
            self.auth_feedback_lbl.configure(text="Access token saved securely.", fg=SUCCESS)
            threading.Thread(target=self._refresh_quota, daemon=True).start()
        except Exception as exc:
            self.auth_feedback_lbl.configure(text=str(exc), fg=DANGER)

    def _sign_out(self) -> None:
        if self.state != "disconnected":
            self._disconnect()
        self.token_store.clear()
        self._refresh_account_badge()
        self.auth_feedback_lbl.configure(text="Signed out.", fg=MUTED)

    def _refresh_quota(self) -> None:
        try:
            auth = self.fxa.ensure_fresh_token()
            p = self.guardian.fetch_proxy_pass(auth.access_token)
            self._quota_max = p.quota_max
            self._quota_remaining = p.quota_remaining
            self.root.after(0, self._update_quota_ui)
        except Exception:
            pass

    def _update_quota_ui(self) -> None:
        if self._quota_max and self._quota_remaining is not None and self._quota_max > 0:
            used = max(0, self._quota_max - self._quota_remaining)
            pct = min(100, (used / self._quota_max) * 100)
            self.quota_bar["value"] = pct
            self.quota_lbl.configure(
                text=f"Remaining: {_format_bytes(self._quota_remaining)} / {_format_bytes(self._quota_max)}"
            )
        elif self._quota_remaining is not None:
            self.quota_lbl.configure(text=f"Remaining: {_format_bytes(self._quota_remaining)}")

    # ---------------- SETTINGS ----------------
    def _save_quick_mode(self) -> None:
        mode = self.mode_var.get()
        if mode == "tun" and not _is_admin():
            messagebox.showwarning(
                "Administrator Required",
                "TUN Mode requires running FoxyVPN as Administrator.\n"
                "Switching back to System Proxy Mode works without Admin privileges.",
            )
        self.settings_mgr.settings.mode = mode
        self.settings_mgr.save()

    def _save_settings(self) -> None:
        s = self.settings_mgr.settings
        try:
            port = int(self.set_port_var.get().strip())
            if not (1 <= port <= 65535):
                raise ValueError("Port must be between 1 and 65535.")
        except ValueError as exc:
            self.settings_feedback_lbl.configure(text=str(exc), fg=DANGER)
            return

        s.socks_port = port
        s.ip_mode = self.set_ip_mode_var.get()
        s.dns_provider = self.set_dns_var.get()
        s.custom_doh_url = self.set_custom_doh_var.get().strip()
        s.utls_fingerprint = self.set_utls_var.get()
        s.tls_fragment_mode = self.set_frag_var.get()
        s.custom_edge_address = self.set_edge_var.get().strip()
        s.custom_sni = self.set_sni_var.get().strip()
        s.bypass_local_network = bool(self.set_bypass_lan_var.get())
        self.settings_mgr.save()
        self.proxy_hint.configure(text=f"Local listener: {s.socks_bind_address}:{s.socks_port}")
        self.settings_feedback_lbl.configure(text="Settings saved ✓", fg=SUCCESS)
        self.root.after(2500, lambda: self.settings_feedback_lbl.configure(text=""))

    # ---------------- CONNECT / DISCONNECT ----------------
    def _toggle_connection(self) -> None:
        if self.state in ("connecting", "connected"):
            self._disconnect()
        else:
            self._connect_async()

    def _set_state(self, state: str, status_text: str, sub_text: str = "") -> None:
        self.state = state
        colour = {"connected": SUCCESS, "connecting": WARNING}.get(state, TEXT)
        self.status_label.configure(text=status_text, fg=colour)
        self.substatus_label.configure(text=sub_text)
        self._draw_power_button()

    def _connect_async(self) -> None:
        if not self.token_store.load():
            self.notebook.select(self.tab_account)
            messagebox.showinfo(
                "Sign In Required", "Please sign in with your Firefox Account first."
            )
            return

        if self.settings_mgr.settings.mode == "tun" and not _is_admin():
            messagebox.showerror(
                "Administrator Required",
                "TUN Mode requires Administrator rights.\nPlease relaunch FoxyVPN as Administrator or select System Proxy Mode.",
            )
            return

        cand = self._selected_candidate()
        if not cand:
            messagebox.showwarning("No Server", "Please wait for the server list to load.")
            return
        cands = fallback_candidates(
            self.countries,
            cand.country_code,
            self.settings_mgr.settings.selected_city_code,
            limit=8,
        ) or [cand]

        self._stop_event.clear()
        self._set_state("connecting", "Connecting…", f"{cand.country_name} • {cand.city_name}")
        threading.Thread(target=self._connect_worker, args=(cands,), daemon=True).start()

    def _acquire_proxy_pass(self):
        auth = self.fxa.ensure_fresh_token()
        try:
            return self.guardian.fetch_proxy_pass(auth.access_token)
        except TokenInvalidError:
            self._enqueue_log("Refreshing access token & activating Guardian entitlement…")
            auth = self.fxa.ensure_fresh_token(force=True)
            try:
                return self.guardian.fetch_proxy_pass(auth.access_token)
            except TokenInvalidError:
                self.guardian.activate_guardian(auth.access_token)
                return self.guardian.fetch_proxy_pass(auth.access_token)

    def _verify_exit(self, timeout: float = 12.0) -> str:
        """Prove traffic really exits via the tunnel; return display string.

        v1.1.0 declared "Connected" as soon as sing-box started and only
        logged a skipped check on failure, so a dead endpoint looked fine.
        """
        s = self.settings_mgr.settings
        proxy_url = f"http://{s.socks_bind_address}:{s.socks_port}"
        proxies = {"http": proxy_url, "https": proxy_url}
        errors: list[str] = []
        # IPv4 first: an IPv6-only exit breaks IPv4-only sites/apps.
        for url in (
            self.remote_config.current.endpoints.exit_check_ipv4,
            self.remote_config.current.endpoints.exit_check,
        ):
            try:
                resp = requests.get(url, proxies=proxies, timeout=timeout)
                if resp.status_code != 200:
                    errors.append(f"{url} HTTP {resp.status_code}")
                    continue
                text = resp.text.strip()
                if text.startswith("{"):
                    ip = str(resp.json().get("ip") or "").strip()
                    if ip:
                        return ip
                ip = loc = ""
                for line in text.splitlines():
                    if line.startswith("ip="):
                        ip = line.split("=", 1)[1].strip()
                    elif line.startswith("loc="):
                        loc = line.split("=", 1)[1].strip()
                if ip:
                    return f"{ip}" + (f" ({loc})" if loc else "")
                errors.append(f"{url}: no ip in response")
            except Exception as exc:
                errors.append(f"{url}: {exc}")
        raise RuntimeError("exit check failed (" + "; ".join(errors) + ")")

    def _connect_worker(self, cands: list[ProxyCandidate]) -> None:
        try:
            p = self._acquire_proxy_pass()
            self._quota_max = p.quota_max
            self._quota_remaining = p.quota_remaining
            self._active_pass_exp = p.expires_at_epoch_seconds
            self.root.after(0, self._update_quota_ui)
            s = self.settings_mgr.settings
            last_error: Exception | None = None

            for attempt, cand in enumerate(cands, 1):
                if self._stop_event.is_set():
                    return
                self._enqueue_log(
                    f"Connecting to {cand.country_name} / {cand.city_name} "
                    f"({cand.host}:{cand.port}) attempt {attempt}/{len(cands)}"
                )
                try:
                    self.runner.start(cand, s, p.token)
                    # Verify BEFORE touching the Windows system proxy, so a
                    # dead endpoint never breaks the whole machine's network.
                    display = self._verify_exit()
                except Exception as exc:
                    last_error = exc
                    self._enqueue_log(f"Server {cand.host} failed: {exc}")
                    self.runner.stop()
                    continue

                self._active_candidate = cand
                if s.mode == "system_proxy":
                    self.sysproxy.enable(s.socks_bind_address, s.socks_port, s.bypass_local_network)
                    self._enqueue_log(f"Windows system proxy enabled -> {s.socks_bind_address}:{s.socks_port}")
                mode_label = {
                    "system_proxy": f"System Proxy • {s.socks_bind_address}:{s.socks_port}",
                    "proxy_only": f"Local Proxy • {s.socks_bind_address}:{s.socks_port}",
                    "tun": "Full VPN (TUN)",
                }.get(s.mode, s.mode)
                self._enqueue_log(f"Exit IP verified: {display}")
                self.root.after(0, lambda d=display: self.lbl_ip.configure(text=d))
                self.root.after(
                    0,
                    lambda c=cand, m=mode_label: self._set_state(
                        "connected", "Connected", f"{c.country_name} ({c.city_name}) • {m}"
                    ),
                )
                self._traffic_thread = threading.Thread(target=self._traffic_loop, daemon=True)
                self._traffic_thread.start()
                self._renew_thread = threading.Thread(target=self._renew_loop, daemon=True)
                self._renew_thread.start()
                threading.Thread(target=self._watchdog_loop, daemon=True).start()
                return

            raise RuntimeError(
                f"All {len(cands)} servers failed. Last error: {last_error}"
            )
        except Exception as exc:
            msg = str(exc)
            self._enqueue_log(f"Connection failed: {msg}")
            self.sysproxy.disable()
            self.runner.stop()
            self.root.after(
                0, lambda m=msg: self._set_state("disconnected", "Connection Failed", m[:70])
            )

    def _watchdog_loop(self) -> None:
        """Detect a silently dead tunnel and reconnect to the next server."""
        failures = 0
        while not self._stop_event.wait(45):
            if self.state != "connected" or not self._active_candidate:
                return
            ok = self.runner.is_running
            if ok:
                try:
                    self._verify_exit(timeout=8)
                except Exception as exc:
                    ok = False
                    self._enqueue_log(f"Health check failed: {exc}")
            if ok:
                failures = 0
                continue
            failures += 1
            if failures < 2:
                continue
            self._enqueue_log("Connection lost — reconnecting…")
            self.sysproxy.disable()
            self.runner.stop()
            cand = self._active_candidate
            cands = fallback_candidates(
                self.countries, cand.country_code, "", limit=8
            )
            # Try other servers first this time.
            cands = [c for c in cands if c.host != cand.host] + [cand]
            self.root.after(
                0, lambda: self._set_state("connecting", "Reconnecting…", "")
            )
            self._connect_worker(cands)
            return

    def _disconnect(self) -> None:
        self._stop_event.set()
        self.sysproxy.disable()
        self.runner.stop()
        self._active_candidate = None
        self._lbl_reset()
        self._set_state("disconnected", "Disconnected", "Select a server and click Connect")
        self._enqueue_log("Disconnected.")

    def _lbl_reset(self) -> None:
        self.lbl_up.configure(text="0 B/s")
        self.lbl_down.configure(text="0 B/s")
        self.lbl_ip.configure(text="—")

    def _traffic_loop(self) -> None:
        while not self._stop_event.is_set() and self.runner.is_running:
            snap = self.runner.fetch_traffic_snapshot()
            if snap:
                up, down = snap
                self.root.after(
                    0,
                    lambda u=up, d=down: (
                        self.lbl_up.configure(text=_format_speed(u)),
                        self.lbl_down.configure(text=_format_speed(d)),
                    ),
                )
            self._stop_event.wait(1.0)

    def _check_exit_ip(self) -> None:
        try:
            display = self._verify_exit()
            self.root.after(0, lambda: self.lbl_ip.configure(text=display))
            self._enqueue_log(f"Exit IP verified: {display}")
        except Exception as exc:
            self._enqueue_log(f"Exit IP check failed: {exc}")

    def _renew_loop(self) -> None:
        while not self._stop_event.is_set():
            now = int(time.time())
            exp = self._active_pass_exp
            # Unknown expiry: renew on a long cadence. The old 240s
            # fallback restarted sing-box every 4 minutes, dropping
            # every live connection each time.
            sleep_for = max(60, (exp - now - 90)) if exp else 1200
            if self._stop_event.wait(sleep_for):
                return
            if not self._active_candidate or self.state != "connected":
                return
            try:
                self._enqueue_log("Renewing proxy pass…")
                p = self._acquire_proxy_pass()
                self._active_pass_exp = p.expires_at_epoch_seconds
                self._quota_max = p.quota_max
                self._quota_remaining = p.quota_remaining
                self.runner.start(self._active_candidate, self.settings_mgr.settings, p.token)
                self.root.after(0, self._update_quota_ui)
                self._enqueue_log("Proxy pass renewed.")
            except Exception as exc:
                self._enqueue_log(f"Proxy pass renewal failed: {exc}")

    def _on_close(self) -> None:
        self._login_cancel.set()
        self._stop_event.set()
        self.sysproxy.disable()
        self.runner.stop()
        self.root.destroy()
