"""Tiny web page for the analyzer. Emails are checked in memory and never stored."""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from analyzer import analyze

LIMIT = 200_000
PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Phishing Email Analyzer</title><style>body{{font-family:system-ui;max-width:720px;margin:auto;padding:16px;background:#0f172a;color:#e2e8f0}}
textarea{{width:100%;height:260px;box-sizing:border-box;background:#1e293b;color:inherit;border:1px solid #334155;border-radius:8px;padding:10px}}
button{{margin-top:8px;padding:12px 20px;border:0;border-radius:8px;background:#6366f1;color:#fff}}li{{margin:6px 0;overflow-wrap:anywhere}}</style>
<h1>Phishing Email Analyzer</h1><p>Paste the full email source (in Gmail: menu, Show original). Remove private details first. A low score does not prove an email is safe.</p>
<form method=post><textarea name=email required></textarea><button>Check email</button></form>{result}"""


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, result=""):
        body = PAGE.format(result=result).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(200)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= LIMIT:
            return self.reply(413, "<p>That email is too large.</p>")
        raw = parse_qs(self.rfile.read(length).decode("utf-8", "replace")).get("email", [""])[0]
        try:
            r = analyze(raw.replace("\r\n", "\n").lstrip())
        except Exception:
            return self.reply(400, "<p>Could not read that email.</p>")
        items = "".join(f"<li><b>{html.escape(f['title'])}</b> (+{f['points']}): {html.escape(f['detail'])}</li>" for f in r["findings"])
        self.reply(200, f"<h2>{r['verdict']} ({r['score']}/100)</h2><ul>{items}</ul>")


if __name__ == "__main__":
    port = os.environ.get("PORT")
    host = "0.0.0.0" if port else "127.0.0.1"  # locally, only this computer can open it
    print(f"Open http://localhost:{port or 8000}  (press Ctrl+C to stop)")
    ThreadingHTTPServer((host, int(port or 8000)), Handler).serve_forever()
