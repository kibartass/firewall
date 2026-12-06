#!/usr/bin/env python3
"""Probe agent for the lab self-check scripts (runs on Machine B).

Inbound firewall rules on Machine A can only be tested from Machine B, so the
self-check scripts on A ask this agent to connect or ping on their behalf.
The agent is restricted to an allow-list from its JSON configuration:

{"bind": "0.0.0.0", "port": 9999,
 "tcp": ["1.2.30.5:23"], "icmp": ["1.2.30.5"]}

Request: GET /probe?proto=tcp&host=1.2.30.5&port=23
Reply:   REACHABLE | UNREACHABLE | FORBIDDEN
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
import json
import os
import socket
import subprocess

CONFIG_PATH = os.environ.get("PROBE_CONFIG", "/etc/firewall-lab-probe.json")
with open(CONFIG_PATH, encoding="utf-8") as config_file:
    CONFIG = json.load(config_file)

BIND = CONFIG.get("bind", "0.0.0.0")
PORT = int(CONFIG.get("port", 9999))
ALLOWED_TCP = set(CONFIG.get("tcp", []))
ALLOWED_ICMP = set(CONFIG.get("icmp", []))
TCP_TIMEOUT = float(CONFIG.get("tcp_timeout", 3))


def probe_tcp(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=TCP_TIMEOUT):
            return True
    except OSError:
        return False


def probe_icmp(host: str) -> bool:
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "2", host],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=6,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


class ProbeHandler(BaseHTTPRequestHandler):
    server_version = "CRCZ-Lab-Probe/1.0"

    def _send(self, status: int, text: str):
        payload = (text + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/health":
            self._send(200, "OK")
            return
        if url.path != "/probe":
            self._send(404, "Not found")
            return
        query = parse_qs(url.query)
        proto = query.get("proto", [""])[0]
        host = query.get("host", [""])[0]
        port = query.get("port", [""])[0]
        if proto == "tcp" and f"{host}:{port}" in ALLOWED_TCP:
            ok = probe_tcp(host, int(port))
        elif proto == "icmp" and host in ALLOWED_ICMP:
            ok = probe_icmp(host)
        else:
            self._send(403, "FORBIDDEN")
            return
        self._send(200, "REACHABLE" if ok else "UNREACHABLE")

    def log_message(self, fmt, *args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer((BIND, PORT), ProbeHandler).serve_forever()
