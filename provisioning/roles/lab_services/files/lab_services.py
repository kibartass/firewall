#!/usr/bin/env python3
"""Small HTTP and TCP banner services for the isolated Firewall Exploration Lab.

The services are described by a JSON file (default /etc/firewall-lab-services.json):

{
  "services": [
    {"type": "tcp",  "bind": "0.0.0.0", "port": 23, "banner": "hello\\n"},
    {"type": "http", "bind": "0.0.0.0", "port": 80, "server_name": "demo",
     "routes": {"/": {"body": "ok\\n", "headers": {"X-Demo": "1"}}}}
  ]
}
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socketserver
import sys
import threading

CONFIG_PATH = os.environ.get("LAB_SERVICES_CONFIG", "/etc/firewall-lab-services.json")


def make_http_handler(spec):
    routes = spec.get("routes", {})
    name = spec.get("server_name", "CRCZ-Lab")

    class Handler(BaseHTTPRequestHandler):
        server_version = name

        def _respond(self, send_body):
            route = routes.get(self.path.split("?", 1)[0])
            if route is None:
                status, body, headers = 404, "Not found\n", {}
            else:
                status, body, headers = 200, route.get("body", ""), route.get("headers", {})
            payload = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            if send_body:
                self.wfile.write(payload)

        def do_GET(self):
            self._respond(True)

        def do_HEAD(self):
            self._respond(False)

        def log_message(self, fmt, *args):
            return

    return Handler


def make_tcp_handler(spec):
    banner = spec.get("banner", "").encode("utf-8")

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.sendall(banner)
            # Echo client data so this behaves like a tiny generic TCP service.
            while True:
                data = self.request.recv(4096)
                if not data:
                    return
                self.request.sendall(data)

    return Handler


class ReusableThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    with open(CONFIG_PATH, encoding="utf-8") as config_file:
        config = json.load(config_file)

    servers = []
    for spec in config["services"]:
        address = (spec.get("bind", "0.0.0.0"), int(spec["port"]))
        try:
            if spec["type"] == "http":
                servers.append(ReusableThreadingHTTPServer(address, make_http_handler(spec)))
            elif spec["type"] == "tcp":
                servers.append(ReusableThreadingTCPServer(address, make_tcp_handler(spec)))
            else:
                raise ValueError(f"unknown service type {spec['type']!r}")
        except OSError as error:
            print(f"cannot bind {address[0]}:{address[1]}: {error}", file=sys.stderr)
            return 1

    for server in servers[1:]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    servers[0].serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
