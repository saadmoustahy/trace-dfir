"""Serveur local de démonstration. Les imports restent en mémoire pendant la requête."""
import csv
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agent import DOSSIER
from analyse import analyser

FICHIERS = {
    "/": ("index.html", "text/html"),
    "/style.css": ("style.css", "text/css"),
    "/app.js": ("app.js", "text/javascript"),
    "/scenario.csv": ("scenario.csv", "text/csv"),
}


class Interface(BaseHTTPRequestHandler):
    def envoyer(self, corps, mime="application/json", code=200):
        self.send_response(code)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(corps)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'")
        self.end_headers()
        self.wfile.write(corps)

    def do_GET(self):
        if self.path not in FICHIERS:
            return self.send_error(404)
        nom, mime = FICHIERS[self.path]
        self.envoyer((DOSSIER / nom).read_bytes(), mime)

    def do_POST(self):
        if self.path != "/analyse":
            return self.send_error(404)
        taille = self.headers.get("Content-Length", "")
        if not taille.isascii() or not taille.isdigit() or len(taille) > 7 or int(taille) > 1000000:
            return self.envoyer(b'{"erreur":"Maximum 1 Mo."}', code=413)
        try:
            resultat = analyser(self.rfile.read(int(taille)))
        except (csv.Error, UnicodeDecodeError):
            message = "Fichier CSV UTF-8 invalide."
        except ValueError as erreur:
            message = str(erreur)
        else:
            return self.envoyer(json.dumps(resultat).encode())
        self.envoyer(json.dumps(dict(erreur=message)).encode(), code=400)


if __name__ == "__main__":
    adresse = os.getenv("DFIR_HOST", "127.0.0.1")
    ThreadingHTTPServer((adresse, 8765), Interface).serve_forever()
