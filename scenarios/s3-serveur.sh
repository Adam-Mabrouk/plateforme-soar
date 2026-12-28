#!/usr/bin/env bash
# Scénario 3, dans la VM attaquant : reçoit le fichier envoyé, pendant 3 minutes. Le contenu est jeté.
set -euo pipefail
# Un serveur d'un scénario précédent peut encore occuper le port : il répondrait à la place de celui-ci.
pkill -u "$(id -un)" -f '^timeout 180 python3' && sleep 1 || true
timeout 180 python3 - <<'PY' || true
import http.server


class Recevoir(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        taille = min(int(self.headers.get("Content-Length", 0)), 1_000_000)
        self.rfile.read(taille)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(f"{taille} octets recus\n".encode())

    def log_message(self, *args):
        pass


http.server.HTTPServer(("", 8000), Recevoir).serve_forever()
PY
