"""Run the local synthetic demo and keep its database isolated to this session."""
import argparse
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener
import webbrowser
from zoneinfo import ZoneInfo

import uvicorn
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.security import authenticate

HOST = "127.0.0.1"
PORT = 5173
URL = f"http://{HOST}:{PORT}"
DIST = Path(__file__).resolve().parents[1] / "frontend" / "dist"


def provision(store, identity):
    token = store.provision()
    with store.transaction(read_only=True) as db:
        address = authenticate(db, "Bearer " + token)["id"]
    return token, address, identity.provision(address)


def run(smoke_test):
    if not (DIST / "index.html").is_file():
        raise RuntimeError("Build the frontend before starting the demo.")
    # Recipient enrollment validates IANA names, which Windows obtains from tzdata.
    ZoneInfo("America/New_York")
    with socket.socket() as listener, tempfile.TemporaryDirectory(prefix="scamsentry-demo-") as session:
        if os.name == "nt":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, PORT))
        os.environ["SCAMSENTRY_DB"] = str(Path(session) / "demo.sqlite3")
        # Import after selecting the session database. main creates the normal app on import.
        from app.main import create_app
        from app.trusted_contacts.identity import Identity

        # Both synthetic roles poll from the same loopback IP.
        api = create_app(rate=240, scheduler_interval=1.0)
        store = api.state.store
        identity = Identity(store)
        accounts = {role: provision(store, identity) for role in ("Owner", "Recipient")}

        @asynccontextmanager
        async def lifespan(_app):
            async with api.router.lifespan_context(api):
                yield

        demo = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
        demo.mount("/api", api)
        demo.mount("/", StaticFiles(directory=DIST, html=True))
        server = uvicorn.Server(uvicorn.Config(demo, access_log=False, proxy_headers=False, log_level="warning"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]})
        thread.start()
        try:
            http = build_opener(ProxyHandler({}))
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and thread.is_alive():
                try:
                    with http.open(URL + "/api/ready", timeout=1) as response:
                        if json.load(response) == {"status": "ready", "scheduler": "running"}:
                            break
                except (HTTPError, URLError, TimeoutError):
                    pass
                time.sleep(0.2)
            else:
                raise RuntimeError("The local API and scheduler did not become ready.")

            with http.open(URL, timeout=5) as response:
                if 'id="root"' not in response.read().decode():
                    raise RuntimeError("The built demo UI is unavailable.")
            for token, address, _ in accounts.values():
                req = Request(URL + "/api/trusted-contacts", headers={"Authorization": "Bearer " + token})
                with http.open(req, timeout=5) as response:
                    if json.load(response)["address"] != address:
                        raise RuntimeError("The synthetic account identity could not be confirmed.")

            if smoke_test:
                print("Demo smoke test passed: UI, scheduler, owner and recipient.")
                return
            print(f"Local demo: {URL}\nKeep these temporary credentials in this terminal.")
            for role, (token, address, key) in accounts.items():
                print(f"\n{role}\nLocal access token: {token}\nContact address: {address}\nSeparate confirmation key: {key}")
            webbrowser.open(URL)
            input("\nPress Enter to stop the demo and remove this session's database. ")
        finally:
            server.should_exit = True
            thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke-test", action="store_true")
    try:
        run(parser.parse_args().smoke_test)
    except KeyboardInterrupt:
        pass
