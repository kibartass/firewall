#!/usr/bin/env python3
"""Smoke-test lab_services.py and lab_probe.py on loopback."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICES = ROOT / "provisioning/roles/lab_services/files/lab_services.py"
PROBE = ROOT / "provisioning/roles/server/files/lab_probe.py"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_http(url: str, process: subprocess.Popen) -> None:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"process exited early with code {process.returncode}")
        try:
            with urllib.request.urlopen(url, timeout=0.3):
                return
        except urllib.error.HTTPError:
            return
        except (OSError, urllib.error.URLError):
            time.sleep(0.1)
    raise TimeoutError(f"{url} did not become ready")


def stop(process: subprocess.Popen) -> None:
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


def get(url: str):
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            return response.status, response.read().decode(), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(), error.headers


def test_services(directory: Path) -> None:
    http_port, news_port, tcp_port = free_port(), free_port(), free_port()
    config = {
        "services": [
            {"type": "tcp", "bind": "127.0.0.1", "port": tcp_port, "banner": "TELNET_FLAG=TEL123\r\n"},
            {
                "type": "http", "bind": "127.0.0.1", "port": http_port, "server_name": "Test/1.0",
                "routes": {
                    "/": {"body": "root\n"},
                    "/flag": {"body": "SOCIAL_FLAG=WEB123\n"},
                    "/capture": {"body": "x\n", "headers": {"X-Lab-Flag": "PCAP12"}},
                },
            },
            {"type": "http", "bind": "127.0.0.1", "port": news_port, "routes": {"/": {"body": "news\n"}}},
        ]
    }
    path = directory / "services.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    env = dict(os.environ, LAB_SERVICES_CONFIG=str(path))
    process = subprocess.Popen([sys.executable, str(SERVICES)], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        base = f"http://127.0.0.1:{http_port}"
        wait_for_http(f"{base}/", process)
        assert "SOCIAL_FLAG=WEB123" in get(f"{base}/flag")[1]
        assert get(f"{base}/capture")[2].get("X-Lab-Flag") == "PCAP12"
        assert get(f"{base}/missing")[0] == 404
        assert get(f"http://127.0.0.1:{news_port}/")[1] == "news\n"
        with socket.create_connection(("127.0.0.1", tcp_port), timeout=2) as conn:
            assert "TELNET_FLAG=TEL123" in conn.recv(4096).decode()
            conn.sendall(b"ping\n")
            assert conn.recv(4096) == b"ping\n"
    finally:
        stop(process)

    # A service that cannot bind must make the program fail (systemd restarts it).
    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen()
        busy = blocker.getsockname()[1]
        path.write_text(json.dumps({"services": [{"type": "tcp", "bind": "127.0.0.1", "port": busy}]}))
        result = subprocess.run([sys.executable, str(SERVICES)], env=env, capture_output=True, timeout=5)
        assert result.returncode == 1, "bind failure must exit with status 1"


def test_probe(directory: Path) -> None:
    probe_port, open_port, closed_port = free_port(), free_port(), free_port()
    config = {
        "bind": "127.0.0.1", "port": probe_port, "tcp_timeout": 1,
        "tcp": [f"127.0.0.1:{open_port}", f"127.0.0.1:{closed_port}"],
        "icmp": [],
    }
    path = directory / "probe.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    env = dict(os.environ, PROBE_CONFIG=str(path))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", open_port))
        listener.listen()
        process = subprocess.Popen([sys.executable, str(PROBE)], env=env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            base = f"http://127.0.0.1:{probe_port}"
            wait_for_http(f"{base}/health", process)
            assert get(f"{base}/probe?proto=tcp&host=127.0.0.1&port={open_port}")[1].strip() == "REACHABLE"
            assert get(f"{base}/probe?proto=tcp&host=127.0.0.1&port={closed_port}")[1].strip() == "UNREACHABLE"
            status, body, _ = get(f"{base}/probe?proto=tcp&host=127.0.0.1&port=22")
            assert (status, body.strip()) == (403, "FORBIDDEN"), (status, body)
            status, body, _ = get(f"{base}/probe?proto=icmp&host=8.8.8.8&port=0")
            assert (status, body.strip()) == (403, "FORBIDDEN"), (status, body)
        finally:
            stop(process)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="firewall-lab-test-") as name:
        directory = Path(name)
        test_services(directory)
        test_probe(directory)
    print("Service smoke tests passed (HTTP routes/headers, TCP banner+echo, bind failure, probe allow-list).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
