"""Pytest configuration: starts the FastAPI mock API on a free port for the
test session and exposes a base_url fixture plus an authenticated client."""

from __future__ import annotations

import socket
import threading
import time

import httpx
import pytest
import uvicorn

from main import app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="session")
def port():
    return _find_free_port()


@pytest.fixture(scope="session")
def base_url(port):
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}"
    # Wait for the server to become reachable.
    for _ in range(100):
        try:
            r = httpx.get(f"{url}/health", timeout=1.0)
            if r.status_code == 200:
                return url
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"mock API did not start on {url}")


@pytest.fixture
def client(base_url):
    return httpx.Client(base_url=base_url, timeout=10.0)


@pytest.fixture(autouse=True)
def _reset_state(base_url):
    """Ensure a clean, protected state before every test."""
    r = httpx.post(f"{base_url}/_test/reset", timeout=5.0)
    r.raise_for_status()
    yield
    httpx.post(f"{base_url}/_test/reset", timeout=5.0)
