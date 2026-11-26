"""DMZ Slack webhook relay for Solid Cloud (deploy/relay.Dockerfile, edge-01 ports 8082/8083).

persona-guard and Alertmanager run on internal isolated tiers without direct webhook egress and post
alerts to this relay on edge-01, which forwards them over HTTPS to the configured `SLACK_URL`.
Retries carry the same `Idempotency-Key` so accepted deliveries are not duplicated in-process.
URLs carry secrets and are never logged; only target names and HTTP statuses are.
"""
import json
import os
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1 << 20


def _valid_target(url):
    u = urllib.parse.urlsplit(url)
    return u.scheme in ("http", "https") and bool(u.hostname)


TARGETS = {
    name: url.strip()
    for name, url in (("slack", os.environ.get("SLACK_URL", "")),)
    if url.strip()
}
for _name, _url in TARGETS.items():
    if not _valid_target(_url):
        raise SystemExit(f"invalid webhook url for {_name}")


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(NoRedirects)


MAX_KEYS = 2000
_delivered = OrderedDict()  # Idempotency-Key -> set of target names that returned 2xx
_lock = threading.Lock()


def send(url, body, key):
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Idempotency-Key"] = key
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with OPENER.open(req, timeout=4) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0  # unreachable / timeout


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.request.settimeout(10)

    def _reply(self, code, payload):
        raw = json.dumps(payload).encode()
        self._send(code, "application/json", raw)

    def _send(self, code, content_type, raw):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        if self.path != "/hook":
            return self._reply(404, {"error": "not found"})
        raw_len = self.headers.get("Content-Length", "").strip()
        if not raw_len.isdigit():
            return self._reply(400, {"error": "valid Content-Length required"})
        length = int(raw_len)
        if length < 0 or length > MAX_BODY:
            return self._reply(413, {"error": "payload too large"})
        body = self.rfile.read(length)
        if len(body) != length:
            return self._reply(400, {"error": "incomplete body"})
        key = self.headers.get("Idempotency-Key")
        with _lock:
            done = set(_delivered.get(key, ())) if key else set()
        results = {}
        for name, url in TARGETS.items():
            if name in done:
                results[name] = "already"  # accepted on an earlier attempt; do not post twice
                continue
            results[name] = send(url, body, key)
            if key and 200 <= results[name] < 300:
                with _lock:
                    _delivered.setdefault(key, set()).add(name)
                    _delivered.move_to_end(key)
                    while len(_delivered) > MAX_KEYS:
                        _delivered.popitem(last=False)
        ok = bool(results) and all(v == "already" or 200 <= v < 300 for v in results.values())
        print("forwarded", results, flush=True)
        if ok:
            # Answer like a Slack incoming webhook (200, text/plain "ok"): Alertmanager's Slack
            # notifier treats any other body as a failed delivery and sends the alert again.
            self._send(200, "text/plain; charset=utf-8", b"ok")
        else:
            self._reply(502, results)

    def log_message(self, *args):
        pass


print("relay targets:", sorted(TARGETS), flush=True)
# PORT lets several relays share one host network (infra/: rdap-relay 8081, alert-relay 8082).
ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()
