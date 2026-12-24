"""Zero-dependency HTTP server: API + static console.

Run:  python3 src/server.py            # http://127.0.0.1:8765
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from aegisops import SCENARIOS, AegisOps, Incident

ROOT = Path(__file__).resolve().parent.parent
ENGINE = AegisOps()


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT / "docs"), **kwargs)

    def _json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if self.path == "/api/health":
            return self._json({"ok": True, "service": "aegisops",
                               "runs_in_memory": len(ENGINE.memory)})
        if self.path == "/api/scenarios":
            return self._json({k: asdict(v) for k, v in SCENARIOS.items()})
        return super().do_GET()

    def do_POST(self):  # noqa: N802
        if self.path != "/api/run":
            return self._json({"error": "not found"}, 404)
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 200_000)
            payload = json.loads(self.rfile.read(length) or b"{}")
            incident = Incident(
                title=str(payload.get("title", "Untitled incident"))[:200],
                logs=str(payload.get("logs", ""))[:50_000],
                service=str(payload.get("service", "unknown-service"))[:100],
            )
            approvals = {str(a) for a in payload.get("approvals", [])}
            report = ENGINE.run(incident, approvals)
            return self._json(asdict(report))
        except Exception as exc:  # noqa: BLE001
            return self._json({"error": str(exc)}, 400)

    def log_message(self, fmt, *args):  # keep console clean
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8765"))
    print(f"AegisOps console: http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
