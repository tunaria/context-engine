"""Local password page for the context-engine vault. Listens on 127.0.0.1 only.
Passwords can be added, replaced, unlocked and removed here; they are never shown or sent back."""
import html, secrets, threading, time, urllib.parse, webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
import ce

PORT = 47615
TOKEN = secrets.token_urlsafe(24)
IDLE_EXIT = 15 * 60
PREFILL = {}
last = [time.time()]

PAGE = '''<!doctype html><meta charset="utf-8"><title>Local passwords</title>
<style>
body{font:15px system-ui,sans-serif;background:#0f1622;color:#dbe6f3;max-width:760px;margin:32px auto;padding:0 16px}
h1{font-size:20px} table{border-collapse:collapse;width:100%%;margin:12px 0 28px}
td,th{padding:7px 9px;border-bottom:1px solid #26344a;text-align:left}
input{background:#16202f;color:#dbe6f3;border:1px solid #2f4263;border-radius:5px;padding:7px 9px;width:100%%;box-sizing:border-box}
label{display:block;margin:10px 0 3px;color:#9db3cf} button{background:#2970b3;color:#fff;border:0;border-radius:5px;padding:7px 14px;cursor:pointer}
button.q{background:#26344a} .lock{color:#ffb454} .msg{background:#16304a;padding:9px 12px;border-radius:5px} small{color:#7f93ad}
form.i{display:inline}
</style>
<h1>Local passwords</h1>
<p><small>Stored encrypted on this PC only (Windows per-user encryption). This page only answers on 127.0.0.1 and closes itself after 15 minutes idle. Saved passwords are never displayed.</small></p>
%(msg)s
<table><tr><th>Name</th><th>User</th><th>Host</th><th>Ports</th><th>State</th><th></th></tr>%(rows)s</table>
<h1>Add or replace</h1>
<form method="post" action="/%(tok)s/set" autocomplete="off">
<label>Name: a short label, not the password (e.g. server). Spaces become dashes.</label><input name="name" required value="%(p_name)s">
<label>Password</label><input name="value" type="password" required autocomplete="new-password" %(focus)s>
<label>Host or IP it belongs to (the command must contain this)</label><input name="host" value="%(p_host)s">
<label>Allowed ports, comma separated (blank = any)</label><input name="ports" placeholder="22" value="%(p_ports)s">
<label>User</label><input name="user" placeholder="deploy" value="%(p_user)s">
<p><button>Save</button></p></form>'''

def render(msg=''):
    rows = ''
    for n, h, p, u, lk, up in ce.vault_rows():
        e = html.escape
        act = '<form class="i" method="post" action="/%s/rm"><input type="hidden" name="name" value="%s"><button class="q">Remove</button></form>' % (TOKEN, e(n))
        if lk:
            act = '<form class="i" method="post" action="/%s/unlock"><input type="hidden" name="name" value="%s"><button>Unlock</button></form> ' % (TOKEN, e(n)) + act
        rows += '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            e(n), e(u or ''), e(h or 'any'), e(p or 'any'),
            '<span class="lock">LOCKED (login was rejected)</span>' if lk else 'ok, saved ' + e(up or ''), act)
    pf = {'p_' + k: html.escape(PREFILL.get(k, '')) for k in ('name', 'host', 'ports', 'user')}
    pf['focus'] = 'autofocus' if PREFILL else ''
    return (PAGE % {**pf, 'msg': '<p class="msg">%s</p>' % html.escape(msg) if msg else '', 'tok': TOKEN,
                    'rows': rows or '<tr><td colspan="6"><small>Nothing saved yet.</small></td></tr>'}).encode('utf-8')

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def ok(self):
        host = self.headers.get('Host', '')
        origin = self.headers.get('Origin')
        good = ('127.0.0.1:%d' % PORT, 'localhost:%d' % PORT)
        return (self.client_address[0] == '127.0.0.1' and host in good
                and self.path.startswith('/' + TOKEN + '/')
                and (origin is None or origin in ('http://' + g for g in good)))

    def send(self, body, code=200):
        self.send_response(code)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        last[0] = time.time()
        if not self.ok():
            return self.send(b'not available', 403)
        self.send(render())

    def do_POST(self):
        last[0] = time.time()
        if not self.ok():
            return self.send(b'not available', 403)
        f = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get('Content-Length', 0))).decode('utf-8'), keep_blank_values=True)
        g = lambda k: (f.get(k) or [''])[0]
        import re
        name, act, msg = re.sub(r'[^A-Za-z0-9_.-]+', '-', g('name')).strip('-'), self.path.rsplit('/', 1)[-1], ''
        if not name:
            msg = 'The Name box was empty; nothing saved. Put a short label there (for example: server).'
        elif act == 'set':
            if g('value'):
                ce.vault_set(name, g('value'), g('host'), g('ports'), g('user'))
                msg = 'Saved "%s".' % name
            else:
                msg = 'Password was empty; nothing saved.'
        elif act in ('rm', 'unlock'):
            c = ce.vdb()
            c.execute('delete from entries where name=?' if act == 'rm' else 'update entries set locked=0 where name=?', (name,))
            c.commit()
            msg = ('Removed "%s".' if act == 'rm' else 'Unlocked "%s".') % name
        self.send(render(msg))

def serve(prefill=None):
    PREFILL.update(prefill or {})
    try:
        srv = HTTPServer(('127.0.0.1', PORT), H)
    except OSError:
        print('The password page is already open in another window (it closes itself after 15 minutes idle).')
        return
    def watchdog():
        while time.time() - last[0] < IDLE_EXIT:
            time.sleep(5)
        srv.shutdown()
    threading.Thread(target=watchdog, daemon=True).start()
    webbrowser.open('http://127.0.0.1:%d/%s/' % (PORT, TOKEN))
    print('Password page opened in your browser on this PC. It closes itself after 15 minutes idle.')
    srv.serve_forever()
