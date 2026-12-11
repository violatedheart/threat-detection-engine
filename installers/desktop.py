"""Start the packaged engine and open its local dashboard."""

import json
import logging
import os
import socket
import sys
import tempfile
import threading
import time
import tkinter as tk
import webbrowser
from http.cookiejar import CookieJar
from pathlib import Path
from secrets import token_urlsafe
from tkinter import messagebox, simpledialog, ttk
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

import uvicorn
import yaml

from tde.api import create_app
from tde.config import Settings
from tde.logging_utils import configure_logging
from tde.security import password_hash

NAME = "Threat Detection Engine"
HOST = "127.0.0.1"
ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
LOG = logging.getLogger("tde.desktop")


def state_directory() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ["LOCALAPPDATA"])
    else:
        base = Path.home() / "Library" / "Application Support"
    return base / NAME


def desktop_settings(state: Path) -> Settings:
    values = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
    values.update(
        database=state / "tde.sqlite3",
        dead_letter=state / "dead-letter.ndjson",
        secrets_file=state / ".env",
        rules_dir=ROOT / "rules",
        intel_dir=state / "intel",
    )
    return Settings.model_validate(values)


def save_password(path: Path, password: str) -> None:
    encoded = "TDE_DASHBOARD_PASSWORD_HASH=" + password_hash(password) + "\n"
    with open(path, "x", encoding="utf-8", opener=_private_file) as file:
        file.write(encoded)


def _private_file(path: str, flags: int) -> int:
    return os.open(path, flags, 0o600)


def make_server(settings: Settings) -> uvicorn.Server:
    return uvicorn.Server(uvicorn.Config(
        create_app(settings), host=HOST, port=settings.port, loop="asyncio", http="h11",
        ws="none", lifespan="on", log_config=None, access_log=False,
        limit_concurrency=64, timeout_graceful_shutdown=8,
    ))


def serve(server: uvicorn.Server, listener: socket.socket) -> threading.Thread:
    worker = threading.Thread(target=server.run, kwargs={"sockets": [listener]})
    worker.start()
    return worker


def choose_password(root: tk.Tk, path: Path) -> bool:
    while True:
        first = simpledialog.askstring(NAME, "Choose a dashboard password (12–256 characters).",
                                       show="*", parent=root)
        if first is None:
            return False
        second = simpledialog.askstring(NAME, "Confirm your dashboard password.",
                                        show="*", parent=root)
        if second is None:
            return False
        if first != second:
            messagebox.showerror(NAME, "The passwords did not match.", parent=root)
            continue
        try:
            save_password(path, first)
        except ValueError as error:
            messagebox.showerror(NAME, str(error), parent=root)
        else:
            return True


def run_desktop(root: tk.Tk, state: Path) -> None:
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    log_file = state / "engine.log"
    configure_logging(log_file)
    # Uvicorn's windowed build has no console. Keep startup failures in the local log.
    engine_log = logging.getLogger("uvicorn.error")
    for handler in logging.getLogger("tde").handlers:
        engine_log.addHandler(handler)
    engine_log.setLevel(logging.INFO)
    settings = desktop_settings(state)
    address = f"http://{HOST}:{settings.port}"
    with socket.socket() as listener:
        if sys.platform == "win32":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            listener.bind((HOST, settings.port))
        except OSError:
            messagebox.showerror(NAME, f"Port {settings.port} is in use. Close the other instance.",
                                 parent=root)
            return
        if not settings.secrets_file.exists() and not choose_password(root, settings.secrets_file):
            return
        server = make_server(settings)
        frame = ttk.Frame(root, padding=20)
        frame.pack()
        status = ttk.Label(frame, text="Starting engine…")
        status.pack(pady=(0, 12))
        open_dashboard = ttk.Button(frame, text="Open dashboard", command=lambda: webbrowser.open(address))
        open_dashboard.state(["disabled"])
        open_dashboard.pack(side="left", padx=(0, 8))
        ttk.Button(frame, text="Quit", command=root.quit).pack(side="left")
        worker = serve(server, listener)

        def ready():
            if server.started and worker.is_alive():
                status.configure(text=f"Sign in as analyst at {address}")
                open_dashboard.state(["!disabled"])
                webbrowser.open(address)
            elif worker.is_alive():
                root.after(100, ready)
            else:
                status.configure(text="The engine could not start.")
                messagebox.showerror(NAME, f"The engine could not start. See {log_file}.", parent=root)

        root.after(100, ready)
        root.protocol("WM_DELETE_WINDOW", root.quit)
        try:
            root.mainloop()
        finally:
            server.should_exit = True
            worker.join()


def smoke_test() -> None:
    """Exercise the bundled runtime, local login, assets, and rules in a temporary directory."""
    tk.Tcl()
    with tempfile.TemporaryDirectory(prefix="tde-installer-") as temp, socket.socket() as listener:
        settings = desktop_settings(Path(temp))
        settings.tails.clear()
        settings.journal.enabled = settings.journal.fallback_auth = False
        settings.windows_events.channels.clear()
        settings.retention.enabled = False
        password = token_urlsafe(24)
        save_password(settings.secrets_file, password)
        listener.bind((HOST, 0))
        server = make_server(settings)
        worker = serve(server, listener)
        try:
            deadline = time.monotonic() + 20
            while not server.started and worker.is_alive() and time.monotonic() < deadline:
                time.sleep(0.05)
            if not server.started:
                raise RuntimeError("The bundled engine did not start.")
            base = f"http://{HOST}:{listener.getsockname()[1]}"
            client = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
            with client.open(base + "/", timeout=5) as response:
                if not response.geturl().endswith("/login"):
                    raise RuntimeError("The dashboard did not require login.")
            request = Request(base + "/api/login", headers={"Content-Type": "application/json"},
                              data=json.dumps({"username": "analyst", "password": password}).encode())
            with client.open(request, timeout=5):
                pass
            for path, text in [
                ("/", b"Security overview"),
                ("/styles.css", b".workspace"),
                ("/dashboard.js", b"renderAlerts"),
                ("/api/rules", b"privileged-user"),
            ]:
                with client.open(base + path, timeout=5) as response:
                    if text not in response.read():
                        raise RuntimeError(f"Missing or invalid bundled resource at {path}.")
        finally:
            server.should_exit = True
            worker.join()


def main() -> int:
    if sys.argv[1:] == ["--self-test"]:
        smoke_test()
        return 0
    root = tk.Tk()
    root.title(NAME)
    root.resizable(False, False)
    try:
        run_desktop(root, state_directory())
        return 0
    except (OSError, ValueError) as error:
        LOG.exception("desktop_start_failed")
        messagebox.showerror(NAME, str(error), parent=root)
        return 1
    finally:
        root.destroy()


if __name__ == "__main__":
    raise SystemExit(main())
