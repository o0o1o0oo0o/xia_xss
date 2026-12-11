#!/usr/bin/env python3
"""Reflection lab server v2 — isolated reflection contexts.

ctx param selects the ONLY spot where `p` is reflected:
  body | script | attr | comment | href | input | title | textarea
  scriptattr | scriptsrc | style | body-escaped
All other spots get benign filler.
"""
import http.server
import socketserver
import urllib.parse
import html
import json
import sys
import threading

LOG = '/tmp/xraylab/requests.log'
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
CT = sys.argv[2] if len(sys.argv) > 2 else 'text/html; charset=utf-8'
lock = threading.Lock()

FILL = {
    'body': 'FILLBODY',
    'script': 'FILLSCRIPT',
    'attr': 'FILLATTR',
    'comment': 'FILLCOMMENT',
    'href': '/FILLHREF',
    'input': 'FILLINPUT',
    'title': 'FILLTITLE',
    'textarea': 'FILLTEXTAREA',
    'scriptattr': 'FILLSATTR',
    'scriptsrc': '/FILLSRC',
    'style': 'FILLSTYLE',
}


def page(ctx, p):
    spots = dict(FILL)
    if ctx == 'noreflect':
        p2 = 'NOTREFLECTED'
    elif ctx == 'strip-script':
        p2 = p.replace('<', '').replace('>', '')  # tags stripped
    elif ctx == 'lower':
        p2 = p.lower()
    else:
        p2 = p
    if ctx == 'body-escaped':
        spots['body'] = html.escape(p)
    else:
        spots[ctx] = p2
    return f'''<!DOCTYPE html>
<html>
<head><title>{spots['title']}</title>
<script src="{spots['scriptsrc']}"></script>
<style>{spots['style']}</style>
</head>
<body>
<div>{spots['body']}</div>
<script>var a = "{spots['script']}"; var b = {spots['script']};</script>
<img src="/x.png" alt="{spots['attr']}">
<!-- {spots['comment']} -->
<a href="{spots['href']}">link</a>
<form><input name="q" value="{spots['input']}"></form>
<textarea>{spots['textarea']}</textarea>
<div onclick="go('{spots['scriptattr']}')">js attr</div>
</body>
</html>'''


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def _log(self, method):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        body = b''
        cl = self.headers.get('Content-Length')
        if cl:
            try:
                body = self.rfile.read(int(cl))
            except Exception:
                pass
        entry = {
            'method': method,
            'path': parsed.path,
            'query': parsed.query,
            'params': qs,
            'headers': dict(self.headers),
            'body': body.decode('utf-8', 'replace') if body else '',
        }
        with lock:
            with open(LOG, 'a') as f:
                f.write(json.dumps(entry, ensure_ascii=False) + '\n')
        return entry

    def _respond(self, text, ct=CT):
        data = text.encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', ct)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        entry = self._log('GET')
        parsed = urllib.parse.urlparse(entry['path'])
        qs = entry['params']

        def val(k):
            v = qs.get(k, [''])
            return v[0] if v else ''

        if parsed.path == '/xsslab':
            ctx = val('ctx') or 'body'
            p = val('p')
            special = ('noreflect', 'strip-script', 'lower', 'body-escaped')
            if ctx in FILL or ctx in special:
                self._respond(page(ctx, p))
            else:
                self._respond('unknown ctx')
        elif parsed.path == '/postform':
            self._respond(page('body', ''))
        else:
            self._respond(page('body', ''))

    def do_POST(self):
        entry = self._log('POST')
        if entry['path'] == '/postform':
            body = entry['body']
            parsed = urllib.parse.parse_qs(body, keep_blank_values=True)
            p = parsed.get('p', [''])[0]
            self._respond(page('body', p))
        else:
            self._respond(page('body', entry['body']))

    def log_message(self, *a):
        pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == '__main__':
    open(LOG, 'a').close()
    with Server(('127.0.0.1', PORT), Handler) as s:
        print(f'listening on 127.0.0.1:{PORT} ct={CT}', flush=True)
        s.serve_forever()
