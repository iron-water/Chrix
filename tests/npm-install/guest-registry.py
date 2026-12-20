# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline guest fixture server; never proxies, writes, or listens outside loopback."""
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
import json
import sys
root=Path(sys.argv[1] if len(sys.argv)==2 else '/opt/chrix-qualification')
allowed=json.loads((root/'registry.json').read_bytes());allowed['/ready']='ready'
class Handler(BaseHTTPRequestHandler):
    def reply(self,body):
        key=allowed.get(self.path);f=root/'tarballs'/(key or 'absent')
        if not key or not f.is_file():self.send_error(404);return
        self.send_response(200);self.send_header('Content-Length',str(f.stat().st_size));self.end_headers()
        if body:
            with f.open('rb') as src:
                while data:=src.read(131072):self.wfile.write(data)
    def do_GET(self):self.reply(True)
    def do_HEAD(self):self.reply(False)
    def log_message(self,*_):pass
with ThreadingHTTPServer(('127.0.0.1',18219),Handler) as http:http.serve_forever()
