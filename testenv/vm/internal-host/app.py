"""Internal-only pivot target for the offensive phase (#99, docs 12.3).

Reachable ONLY from the lab's internal network, never published to the host or the internet.
The pivot step (#105) reaches it after compromising the dev portal (vuln-app). It holds
fictitious "loot" and a flag that proves a successful pivot. Nothing here is real.
"""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

FLAG = "QN-SENTRY{pivoted_to_the_internal_host}"
LOOT = {
    "service": "internal-backups",
    "note": "fictitious lab data, nothing real",
    "db_password": "not-a-real-password",
    "flag": FLAG,
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = json.dumps(LOOT, indent=2).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        # No request logging: no client addresses are stored (GDPR, 5.3)
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
