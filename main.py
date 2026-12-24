from __future__ import annotations

import atexit
import sys
import tkinter as tk
from pathlib import Path

# Ensure windows/ directory is on sys.path when running directly
ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ui.app import FoxyVpnApp


def main() -> None:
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


if __name__ == "__main__":
    main()
