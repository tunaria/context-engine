"""Local context engine + password vault for Claude Code. The index and the passwords stay on this PC.

  ce.py reindex [--all]         update the search index (idle priority, incremental)
  ce.py search WORDS [--all | --project NAME] [-n N]
  ce.py prune [--yes]           count (or remove) chats in the index whose file was deleted
  ce.py brief                   one-page "where we are" for the current workspace
  ce.py vault list|set NAME|rm NAME|unlock NAME
  ce.py run NAME -- plink ...   run a command with a stored password (never printed)
  ce.py web                     local page (127.0.0.1 only) to add passwords
  ce.py hook                    entry point for the Claude Code hooks
"""
import ctypes, hashlib, ctypes.wintypes as wt, glob, json, os, re, sqlite3, subprocess, sys, time

HOME = os.path.dirname(os.path.abspath(__file__))
IDX = os.path.join(HOME, 'index')
DB = os.path.join(IDX, 'ce.db')
VAULT = os.path.join(HOME, 'vault.db')
LOCK = os.path.join(IDX, 'reindex.lock')
STAMP = os.path.join(IDX, 'reindex.last')     # when the last update finished
STOP_COOLDOWN = 180                            # the end-of-reply hook updates at most every 3 minutes
STATE = os.path.join(IDX, 'state')
CLAUDE_DIR = os.environ.get('CLAUDE_CONFIG_DIR') or os.path.join(os.path.expanduser('~'), '.claude')
PROJECTS = os.path.join(CLAUDE_DIR, 'projects')
_ME = os.path.join(HOME, 'ce.py').replace('\\', '/')
SELF = 'python ' + ('"%s"' % _ME if ' ' in _ME else _ME)
RECENT_DAYS = 7
SERVER_TOOLS = ('plink', 'pscp', 'psftp')
FAIL_MARKS = ('access denied', 'password was not accepted', 'configured password')
# A real rejected login: plink/pscp/psftp (PuTTY 0.85) print these as whole lines of their own and then
# exit non-zero. Remote command output that merely contains the words (a database client's "ERROR 1045 ...
# Access denied for user", a script line echoed by bash) is not a login failure and must not lock the entry.
LOGIN_REJECT_LINES = ('access denied', 'fatal error: configured password was not accepted',
                      'configured password was not accepted')


def login_rejected(line):
    """True when this output line is the SSH tool's own rejected-login message."""
    if isinstance(line, bytes):
        line = line.decode('utf-8', 'replace')
    return line.strip().lower() in LOGIN_REJECT_LINES

# ---------------------------------------------------------------- vault (DPAPI)
class _BLOB(ctypes.Structure):
    _fields_ = [('cb', wt.DWORD), ('pb', ctypes.POINTER(ctypes.c_char))]

_ENTROPY = b'context-engine-vault-v1'

def _blob(b):
    buf = ctypes.create_string_buffer(b, len(b))
    return _BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

def _dpapi(fn, data):
    inb, _k1 = _blob(data)
    ent, _k2 = _blob(_ENTROPY)
    out = _BLOB()
    if not fn(ctypes.byref(inb), None, ctypes.byref(ent), None, None, 0, ctypes.byref(out)):
        raise OSError('Windows could not %s the vault entry' % ('encrypt' if fn is _protect else 'decrypt'))
    try:
        return ctypes.string_at(out.pb, out.cb)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pb)

_protect = ctypes.windll.crypt32.CryptProtectData
_unprotect = ctypes.windll.crypt32.CryptUnprotectData

def vdb():
    c = sqlite3.connect(VAULT, timeout=10)
    c.execute('create table if not exists entries(name text primary key, host text, ports text, '
              'user text, blob blob, locked int default 0, updated text)')
    return c

def vault_set(name, value, host='', ports='', user=''):
    c = vdb()
    c.execute('insert or replace into entries(name,host,ports,user,blob,locked,updated) values(?,?,?,?,?,0,?)',
              (name, host.strip(), ports.replace(' ', ''), user.strip(),
               _dpapi(_protect, value.encode('utf-8')), time.strftime('%Y-%m-%d %H:%M')))
    c.commit()

def vault_rows():
    return vdb().execute('select name,host,ports,user,locked,updated from entries order by name').fetchall()

def vault_values():
    out = []
    try:
        for (b,) in vdb().execute('select blob from entries'):
            try:
                v = _dpapi(_unprotect, b).decode('utf-8')
                if len(v) >= 4:
                    out.append(v)
            except OSError:
                pass
    except sqlite3.Error:
        pass
    return out

# ---------------------------------------------------------------- redaction
# The lines after a private key's header: key text, line ends (also written as \\n), header fields and line numbers.
# Ordinary words stop it, so a page that only mentions the header line keeps its text.
_KEY_BODY = (r'(?:\s|\\[nr]|\d{1,6}(?:\t|\u2192|[:|])|(?:Proc-Type|DEK-Info|Comment|Version): [^\r\n]*|[A-Za-z0-9+/=]{16,})+'
             r'(?:[A-Za-z0-9+/=]{1,15}\Z)?')
_PATS = [
    r'gh[pousr]_[A-Za-z0-9]{36}', r'github_pat_\w{40,}',
    r'[MN][\w-]{23,25}\.[\w-]{6}\.[\w-]{27,}',
    r'discord(?:app)?\.com/api/webhooks/\d+/[\w-]{20,}',
    r'(?<=://)[^/\s:@"\']+:[^@\s/"\'$]{4,}(?=@)',
    r'(?i)(?<=-pw )\\?["\']?[^\s"\'\\$*<]{4,}',
    r'(?i)(?<=mysql_root_password=)\S+',
    r'(?i)((?:password|passwd|secret|api_?key|token)["\']?\s*[:=]\s*["\'])[^"\'\s$]{6,}(?=["\'])',
    r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{20,}?-----END [A-Z ]*PRIVATE KEY-----',
    r'-----BEGIN [A-Z ]*PRIVATE KEY-----' + _KEY_BODY,                         # a key whose END line is missing
    r'(Private-Lines: \d+)' + _KEY_BODY,                                       # PuTTY .ppk
    r'\bsk-(?:ant|proj|svcacct|admin)-[\w-]{20,}', r'\bsk-[A-Za-z0-9]{32,}\b',  # Anthropic, OpenAI
    r'\bhf_[A-Za-z0-9]{30,}\b',                                               # Hugging Face
    r'(?i)(\bauthorization["\']?\s*[:=]\s*["\']?(?:bearer|basic|token)\s+)[^\s"\'$<]{8,}',
    r'(?i)(\b(?:set-)?cookie["\']?\s*:\s*["\']?)(?=[\w.-]+=)[^\r\n"\']{8,}',
    # PASSWORD=value and "password: value" lines without quotes. A $VARIABLE or <placeholder> is kept.
    r'(?i)((?:password|passwd|secret|api_?key|token)=)(?![$<{(\[%])[^\s"\'`]{6,}',
    r'(?im)^([ \t]*[\w-]*(?:password|passwd|secret|api_?key|token):[ \t]+)(?![$<{(\[%])(?=\S*\d)[^\s"\'`]{8,}(?=[ \t]*$)',
    r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b',                                          # AWS access key ids
    r'(?<![A-Za-z0-9/+])(?![0-9a-fA-F]{40})[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])(?=[`"\'\s]|$)',   # AWS secret keys, other 40-char keys
    r'\b(?:sk|rk|pk)_live_[A-Za-z0-9]{16,}\b',                                 # Stripe
    r'\bAIza[0-9A-Za-z_-]{35}\b',                                              # Google
    r'\bxox[abpors]-[A-Za-z0-9-]{10,}\b',                                      # Slack
    r'(?i)((?:smtp|mail|db|database|api|app)[ _-]?(?:password|pass|secret|key)\W{0,6}[`"\']?)[^`"\'\s<>]{6,}',
]
_RX = [re.compile(p) for p in _PATS]

def redact(s, values=()):
    for v in values:
        if v in s:
            s = s.replace(v, '[vault-secret]')
    for rx in _RX:
        s = rx.sub(lambda m: (m.group(1) if m.lastindex else '') + '[redacted]', s)
    return s

CLEAN_WINDOW = 65536                           # how much of a long text is cleaned before it is cut

def clip(s, n, values=()):
    """Clean first, cut second: cutting first can remove the part of a secret its pattern needs."""
    return redact(s[:max(n, CLEAN_WINDOW)], values)[:n]

# ---------------------------------------------------------------- index
def db():
    os.makedirs(IDX, exist_ok=True)
    c = sqlite3.connect(DB, timeout=300)
    c.executescript('''pragma journal_mode=WAL; pragma synchronous=NORMAL;
        create table if not exists files(path text primary key, offset int, lines int);
        create table if not exists kbhash(rid integer primary key, sha text, project text);
        create index if not exists kbhash_sha on kbhash(sha);
        create index if not exists kbhash_project on kbhash(project, rid);
        create virtual table if not exists docs using fts5(text, project unindexed, kind unindexed,
            src unindexed, ts unindexed, tokenize='porter unicode61');''')
    return c

def _texts(o):
    """Yield (kind, text) for one transcript record. The text is whole and not cleaned: see indexed_text."""
    t = o.get('type')
    if t not in ('user', 'assistant'):
        return
    content = (o.get('message') or {}).get('content')
    if isinstance(content, str):
        yield ('summary' if o.get('isCompactSummary') else t), content
        return
    for b in content or []:
        bt = b.get('type')
        if bt == 'text':
            yield ('summary' if o.get('isCompactSummary') else t), b.get('text') or ''
        elif bt == 'tool_use':
            i = b.get('input') or {}
            s = i.get('command') or i.get('file_path') or i.get('prompt') or i.get('pattern') or ''
            if s:
                yield 'tool', '%s: %s' % (b.get('name'), s)
        elif bt == 'tool_result':
            c = b.get('content')
            if isinstance(c, list):
                c = ' '.join(x.get('text', '') for x in c if isinstance(x, dict))
            if c:
                yield 'result', str(c)

KEEP = {'tool': 3000, 'result': 1500}          # characters stored of a command and of its output
BATCH = 2000                                   # rows written at a time
REDACT_VERSION = 1                             # raise it when _PATS gains a pattern: stored rows are cleaned again, once

def indexed_text(kind, text, values=()):
    return clip(text, KEEP[kind], values) if kind in KEEP else redact(text, values)

def index_chat(c, f, off, lines, project, values):
    """Add the new part of one chat. Read line by line and saved with its position every BATCH rows, so memory use
    does not grow with the file and an interrupted run goes on where it stopped. Returns the rows added."""
    added, rows = 0, []
    def save():
        c.executemany('insert into docs(text,project,kind,src,ts) values(?,?,?,?,?)', rows)
        c.execute('insert or replace into files values(?,?,?)', (f, off, lines))
        c.commit()
        n = len(rows)
        rows.clear()
        return n
    with open(f, 'rb') as fh:
        fh.seek(off)
        for raw in fh:
            if not raw.endswith(b'\n'):
                break                            # still being written: next time
            off += len(raw)
            if raw == b'\n':
                continue
            lines += 1
            try:
                o = json.loads(raw)
            except ValueError:
                continue
            for kind, text in _texts(o):
                if text.strip():
                    rows.append((indexed_text(kind, text, values), project, kind, '%s#%d' % (f, lines), o.get('timestamp') or ''))
            if len(rows) >= BATCH:
                added += save()
    return added + save()

def _shrink(c):
    try:
        c.execute('vacuum')
        c.execute('pragma wal_checkpoint(truncate)')
    except sqlite3.OperationalError:             # disk nearly full, or a search is reading: the rows are clean anyway
        pass

def reclean(c, values):
    """Clean the rows stored by an older version with today's patterns. Runs once per REDACT_VERSION."""
    if c.execute('pragma user_version').fetchone()[0] >= REDACT_VERSION:
        return 0
    last, changed = 0, 0
    while True:
        rows = c.execute('select rowid, text from docs where rowid > ? order by rowid limit ?', (last, BATCH)).fetchall()
        if not rows:
            break
        last = rows[-1][0]
        new = [(t, rid) for rid, old in rows for t in (redact(old, values),) if t != old]
        c.executemany('update docs set text=? where rowid=?', new)
        c.commit()
        changed += len(new)
    if changed:
        c.execute("insert into docs(docs) values('optimize')")   # drops the old words from the search tables
    c.execute('pragma user_version=%d' % REDACT_VERSION)
    c.commit()
    if changed:
        _shrink(c)                               # and the old text from the file's free pages
    return changed

def prune(yes=False):
    """Chats whose file is gone. Claude Code removes old chats by itself, so this is never automatic: the index may
    hold the only copy."""
    if not os.path.isdir(PROJECTS):
        return 'chat folder not found, nothing changed: %s' % PROJECTS
    c = db()
    gone = set(p for (p,) in c.execute("select path from files where path not like 'mem:%' and path not like 'kb:%'")
               if not os.path.exists(p))
    rids = [(rid,) for rid, src in c.execute("select rowid, src from docs where kind not in ('doc','code','memory')")
            if src.rsplit('#', 1)[0] in gone] if gone else []
    if not yes:
        return '%d deleted chats, %d pieces still in the index. Remove them for good: ce.py prune --yes' % (len(gone), len(rids))
    c.executemany('delete from docs where rowid=?', rids)
    c.executemany('delete from files where path=?', [(p,) for p in gone])
    c.commit()
    if gone:
        c.execute("insert into docs(docs) values('optimize')")
        c.commit()
        _shrink(c)
    return 'removed %d deleted chats, %d pieces' % (len(gone), len(rids))

def reindex(all_files=False):
    # One update at a time, held by the operating system for as long as this process lives.
    import msvcrt
    os.makedirs(IDX, exist_ok=True)
    lockfh = open(LOCK, 'a+')
    try:
        msvcrt.locking(lockfh.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        lockfh.close()
        return 'already running'
    try:
        ctypes.windll.kernel32.SetPriorityClass(ctypes.windll.kernel32.GetCurrentProcess(), 0x40)  # idle
        c = db()
        values = vault_values()
        reclean(c, values)
        known = dict((p, (o, n)) for p, o, n in c.execute("select path,offset,lines from files where path not like 'mem:%'"))
        added = 0
        for f in glob.glob(os.path.join(PROJECTS, '**', '*.jsonl'), recursive=True):
            size = os.path.getsize(f)
            off, lines = known.get(f, (None, 0))
            if all_files and off and not lines:
                off = 0                          # an older chat that a normal update had skipped
            if off is None:
                if not all_files and time.time() - os.path.getmtime(f) > RECENT_DAYS * 86400:
                    c.execute('insert or replace into files values(?,?,0)', (f, size))
                    continue
                off = 0
            if size <= off:
                continue
            project = os.path.relpath(f, PROJECTS).split(os.sep)[0]
            added += index_chat(c, f, off, lines, project, values)
            time.sleep(0.02)
        # Memory files: re-read only when changed. Each one's row id is kept in `files` under "mem:<path>"
        # (offset = mtime, lines = row id), so an update deletes by row id instead of scanning the whole index.
        mem = dict((p[4:], (o, n)) for p, o, n in c.execute("select path,offset,lines from files where path like 'mem:%'"))
        if not mem:  # first run of this scheme: drop the memory rows written the old way (one scan, once)
            c.execute("delete from docs where kind='memory'")
        seen = set()
        for f in glob.glob(os.path.join(PROJECTS, '*', 'memory', '*.md')):
            seen.add(f)
            mt = int(os.path.getmtime(f))
            old = mem.get(f)
            if old and old[0] == mt:
                continue
            if old:
                c.execute('delete from docs where rowid=?', (old[1],))
            project = os.path.relpath(f, PROJECTS).split(os.sep)[0]
            mtext = open(f, encoding='utf-8', errors='replace').read()
            cur = c.execute('insert into docs(text,project,kind,src,ts) values(?,?,?,?,?)',
                            (redact(mtext, values), project, 'memory', f,
                             time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(mt))))
            c.execute('insert or replace into files values(?,?,?)', ('mem:' + f, mt, cur.lastrowid))
            if old:
                c.execute('delete from kbhash where rid=?', (old[1],))
            c.execute('insert or replace into kbhash values(?,?,?)',
                      (cur.lastrowid, hashlib.sha1(mtext.encode('utf-8', 'replace')).hexdigest(), project))
            added += 1
        for f, (_, rid) in mem.items():  # memory files that were deleted
            if f not in seen:
                c.execute('delete from docs where rowid=?', (rid,))
                c.execute('delete from files where path=?', ('mem:' + f,))
        c.commit()
        kb = kb_update(c, values, force=all_files)
        open(STAMP, 'w').write(str(time.time()))
        return 'indexed %d new pieces (%d workspace files)' % (added, kb)
    finally:
        try:
            msvcrt.locking(lockfh.fileno(), msvcrt.LK_UNLCK, 1)
            lockfh.close()
        except OSError:
            pass

# ---------------------------------------------------------------- workspace knowledge base
# Per workspace (workspaces.json), three kinds of source:
#   - folders on this PC ("roots" as plain paths): docs in full, code as names with line numbers
#   - git branches ({"git": repo, "ref": "origin/main"}): read from the fetched branch with git, never
#     from the working folder, so the index shows what that branch holds even when the checkout is elsewhere
#   - read-only copies of folders on the servers ("server_roots"), pulled over the vault at most hourly into
#     mirror/<name>, then indexed like a folder
# One row per file, tracked in `files` as "kb:<workspace>|<source>" (offset = version: mtime, or the git blob
# id; lines = row id). A changed file is re-read; a file that left its source is removed. No source text of
# code is stored, only names.
WSFILE = os.path.join(HOME, 'workspaces.json')
MIRROR = os.path.join(HOME, 'mirror')
KB_STAMP = os.path.join(IDX, 'kb.last')
SRV_STAMP = os.path.join(IDX, 'servers.last')
KB_INTERVAL = 900                       # folders and branches: at most every 15 minutes
SRV_INTERVAL = 3600                     # server copies: at most hourly
KB_MAX = 2 * 1024 * 1024                # bigger files are skipped
DOC_EXT = ('.md', '.markdown', '.txt')
CODE_EXT = ('.cpp', '.cc', '.c', '.h', '.hpp', '.lua', '.py', '.js', '.mjs', '.cjs', '.ts', '.pl', '.pm', '.sh', '.ps1', '.sql')
SECRET_NAME = re.compile(r'(?i)(^\.env|\.env$|secret|credential|password|passwd|token|api[ _.-]?key|cookies?\.(?:txt|md|markdown)$|\.pem$|\.key$|id_rsa|vault)')
GIT_SRC = re.compile(r'^(.+?)@(origin/[^:]+):(.+)$')
SYM_RX = [
    re.compile(r'^\s*RULE_[A-Z]+\(\s*(\w+)\s*,\s*(\w+)'),
    re.compile(r'^(?:[A-Za-z_][\w:<>,\*&\s]*?\s+)?\*?&?\s*([A-Za-z_]\w*(?:::~?\w+)+)\s*\([^;]*$'),
    re.compile(r'^(?:static\s+|inline\s+|extern\s+)*[A-Za-z_][\w<>\*&\s]*\s+\*?([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:const\s*)?\{?\s*$'),
    re.compile(r'^\s*(?:typedef\s+)?(?:struct|enum(?:\s+class)?|class|union)\s+(?:__\w+\s+)?([A-Za-z_]\w*)\s*(?::[^{;]*)?\{?\s*$'),
    re.compile(r'^\s*(?:local\s+)?function\s+([\w.:]+)\s*\('),
    re.compile(r'^\s*(?:async\s+)?def\s+(\w+)|^\s*class\s+(\w+)'),
    re.compile(r'^\s*(?:export\s+)?(?:default\s+)?class\s+(\w+)'),
    re.compile(r'^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>'),
    re.compile(r'^\s*sub\s+(\w+)'),
    re.compile(r'^\s*([A-Za-z_][\w-]*)\s*\(\)\s*\{'),
    re.compile(r'^\s*#define\s+([A-Z][A-Z0-9_]{3,})\b'),
    re.compile(r'(?i)^\s*(?:create\s+table\s+(?:if\s+not\s+exists\s+)?|alter\s+table\s+|insert\s+(?:ignore\s+)?into\s+|replace\s+into\s+|update\s+)`?(\w+)'),
]
SQL_RX = SYM_RX[-1]
CPP_NOT = {'if', 'for', 'while', 'switch', 'return', 'sizeof', 'catch', 'else', 'main'}

# Folder and file names never read, when workspaces.json does not say otherwise.
DEFAULT_SKIP = ('node_modules', '.git', 'build', 'build-*', 'dist', '__pycache__', 'bin', 'obj', 'out', '.venv', 'venv',
                '*.bak*', '*backup*')

def ws_config():
    try:
        return json.load(open(WSFILE, encoding='utf-8-sig'))
    except (OSError, ValueError):
        return {'skip': list(DEFAULT_SKIP), 'workspaces': {}}

def ws_broken():
    """True when workspaces.json is there but cannot be read (a typo). It is then left alone, never replaced."""
    try:
        json.load(open(WSFILE, encoding='utf-8-sig'))
    except ValueError:
        return True
    except OSError:
        pass
    return False

def _too_big(norm):
    """The user's home folder, any folder above it, and whole drives never become workspaces by themselves."""
    home = os.path.normpath(os.path.expanduser('~')).replace(chr(92), '/').rstrip('/').lower()
    return home == norm or home.startswith(norm + '/') or bool(re.fullmatch(r'[a-z]:', norm))

def ws_autoadd(cwd):
    """A workspace Claude starts in for the first time gets a map entry: its own folder as the root."""
    if not cwd or not os.path.isdir(cwd) or ws_broken():
        return
    norm = os.path.normpath(cwd).replace(chr(92), '/').rstrip('/').lower()
    never = [os.path.normpath(p).replace(chr(92), '/').rstrip('/').lower() for p in ws_config().get('never_add') or []]
    if _too_big(norm) or any(norm == p or norm.startswith(p + '/') for p in never):
        return
    key = project_for(cwd)
    cfg = ws_config()
    if any(k.lower() == key.lower() for k in cfg.get('workspaces', {})):
        return
    cfg.setdefault('workspaces', {})[key] = {'name': os.path.basename(os.path.normpath(cwd)) or cwd, 'notes': [],
                                             'roots': [os.path.normpath(cwd).replace(chr(92), '/')]}
    tmp = WSFILE + '.tmp'
    open(tmp, 'w', encoding='utf-8').write(json.dumps(cfg, indent=2))
    os.replace(tmp, WSFILE)
    try:
        os.remove(KB_STAMP)       # the new workspace is indexed at the next update
    except OSError:
        pass

def ws_entry(project):
    for k, v in ws_config().get('workspaces', {}).items():
        if k.lower() == (project or '').lower():
            return v
    return None

def _skipped(name, pats):
    import fnmatch
    low = name.lower()
    return any(fnmatch.fnmatch(low, p.lower()) for p in pats)

def _kind(name):
    ext = os.path.splitext(name)[1].lower()
    return 'doc' if ext in DOC_EXT else 'code' if ext in CODE_EXT else None

def symbols_text(text, fname):
    """Names with line numbers from one file's text. SQL files give each table they touch once."""
    out, seen_sql = [], set()
    is_sql = fname.lower().endswith('.sql')
    for n, line in enumerate(text.splitlines(), 1):
        if len(line) > 400:
            continue
        for rx in (SYM_RX if not is_sql else [SQL_RX] + SYM_RX[:-1]):
            m = rx.match(line)
            if not m:
                continue
            g = [x for x in m.groups() if x]
            name = ':'.join(g) if rx is SYM_RX[0] else (g[0] if g else '')
            if not name or name in CPP_NOT:
                break
            if rx is SQL_RX:
                if name.lower() in seen_sql:
                    break
                seen_sql.add(name.lower())
            out.append('%s@%d' % (name, n))
            break
    return out

def _row_text(kind, text, fname):
    if kind == 'doc':
        return text
    syms = symbols_text(text, fname)
    # a file with no names still answers a search for its own name
    return os.path.basename(fname) + ' ' + ' '.join(syms)

def _kbgit(repo, *args, data=None, timeout=120):
    env = dict(os.environ, GIT_TERMINAL_PROMPT='0')
    return subprocess.run(['git', '-C', repo] + list(args), input=data, capture_output=True, timeout=timeout,
                          env=env, creationflags=0x08000000)

def _skip_rx(pats):
    import fnmatch
    return re.compile('|'.join('(?:%s)' % fnmatch.translate(p.lower()) for p in pats) or r'(?!x)x')

def kb_sources(cfg):
    """{(workspace key, source): (kind, version, reader, ts)}; reader() gives the file's text."""
    skip = list(cfg.get('skip') or [])
    out = {}
    for key, w in cfg.get('workspaces', {}).items():
        pats = skip + list(w.get('skip') or [])
        rx = _skip_rx(pats)
        roots = list(w.get('roots') or [])
        roots += [os.path.join(MIRROR, r['name']) for r in (w.get('server_roots') or [])]
        for root in roots:
            if isinstance(root, dict):
                _git_source(key, root, pats, out)
                continue
            stack = [os.path.normpath(root)]
            while stack:
                d = stack.pop()
                try:
                    it = os.scandir(d)
                except OSError:
                    continue
                with it:
                    for e in it:
                        low = e.name.lower()
                        try:
                            if e.is_dir(follow_symlinks=False):
                                if not rx.match(low) and not e.is_symlink():
                                    stack.append(e.path)
                                continue
                        except OSError:
                            continue
                        kind = _kind(low)
                        if not kind or rx.match(low) or SECRET_NAME.search(e.name):
                            continue
                        try:
                            st = e.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if st.st_size > KB_MAX:
                            continue
                        mt = int(st.st_mtime)
                        path = e.path
                        out[(key, path)] = (kind, mt, (lambda p=path: open(p, encoding='utf-8', errors='replace').read()),
                                            time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(mt)))
    return out

def _git_source(key, root, pats, out):
    repo, ref = os.path.normpath(root['git']), root['ref']
    remote, _, branch = ref.partition('/')
    try:
        _kbgit(repo, 'fetch', '-q', remote, branch, timeout=180)
    except subprocess.TimeoutExpired:
        pass
    r = _kbgit(repo, 'log', '-1', '--format=%ct %h', ref)
    if r.returncode != 0:
        return
    ct, commit = r.stdout.decode().split()
    ts = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(int(ct)))
    r = _kbgit(repo, 'ls-tree', '-r', '-l', ref)
    want = []
    for line in r.stdout.decode('utf-8', 'replace').splitlines():
        meta, _, path = line.partition('\t')
        parts = meta.split()
        if len(parts) < 4 or parts[1] != 'blob' or not parts[3].isdigit() or int(parts[3]) > KB_MAX:
            continue
        segs = path.split('/')
        if any(_skipped(sg, pats) for sg in segs[:-1]) or _skipped(segs[-1], pats) or SECRET_NAME.search(segs[-1]):
            continue
        kind = _kind(segs[-1])
        if kind:
            want.append((path, parts[2], kind))
    cache = {}
    def reader(sha):
        if sha not in cache:
            cache.clear()
            cache[sha] = _kbgit(repo, 'cat-file', 'blob', sha).stdout.decode('utf-8', 'replace')
        return cache[sha]
    for path, sha, kind in want:
        src = '%s@%s:%s' % (repo, ref, path)
        out[(key, src)] = (kind, int(sha[:15], 16), (lambda s=sha: reader(s)), ts + ' ' + commit)

def pull_servers(cfg, force=False):
    """Read-only copies of the server folders named in server_roots, into mirror/<name>."""
    try:
        last = os.path.getmtime(SRV_STAMP)
    except OSError:
        last = 0
    if not force and time.time() - last < SRV_INTERVAL:
        return 0
    open(SRV_STAMP, 'a').close()
    os.utime(SRV_STAMP, None)
    import tarfile, tempfile, shutil
    n = 0
    for w in cfg.get('workspaces', {}).values():
        for r in w.get('server_roots') or []:
            name = r['name']
            # "only": the file types worth copying from that folder (a folder can hold stale copies of other code)
            exts = ' -o '.join("-name '*%s'" % e for e in (r.get('only') or DOC_EXT + CODE_EXT) if re.fullmatch(r'\.[A-Za-z0-9]{1,6}', e))
            if not re.fullmatch(r'[A-Za-z0-9_.-]+', name) or not re.fullmatch(r'/[A-Za-z0-9_./-]+', r['path']):
                continue
            depth = '-maxdepth %d' % int(r['depth']) if r.get('depth') else ''
            prune = ' -o '.join("-name '%s'" % x for x in ['node_modules', '.git', '_bak*', '*.bak*', 'build', 'data', '__pycache__'])
            cmd = ("cd '%s' && find . %s \\( -type d \\( %s \\) -prune \\) -o \\( -type f -size -2M \\( %s \\) "
                   "! -name '.env*' ! -iname '*secret*' ! -iname '*password*' -print \\) | tar -czf - -T - 2>/dev/null"
                   % (r['path'], depth, prune, exts))
            argv = [sys.executable, os.path.join(HOME, 'ce.py'), 'run', r.get('vault', 'server'), '--', 'plink', '-ssh',
                    '-P', str(r.get('port', 22))]
            if r.get('hostkey'):
                argv += ['-hostkey', r['hostkey']]
            argv += [(r['user'] + '@' if r.get('user') else '') + r['host'], cmd]
            try:
                res = subprocess.run(argv, capture_output=True, timeout=300, creationflags=0x08000000)
            except subprocess.TimeoutExpired:
                continue
            if res.returncode != 0 or len(res.stdout) < 64:
                continue
            tmp = tempfile.mkdtemp(prefix='mirror-', dir=HOME)
            try:
                with tarfile.open(fileobj=__import__('io').BytesIO(res.stdout), mode='r:gz') as tf:
                    members = [m for m in tf.getmembers() if m.isfile() and not m.name.startswith('/') and '..' not in m.name.split('/')]
                    tf.extractall(tmp, members=members)
                dest = os.path.join(MIRROR, name)
                if os.path.isdir(dest):
                    shutil.rmtree(dest)
                os.makedirs(MIRROR, exist_ok=True)
                os.replace(tmp, dest)
                n += 1
            except (tarfile.TarError, OSError):
                shutil.rmtree(tmp, ignore_errors=True)
    return n

def kb_update(c, values, force=False):
    try:
        last = os.path.getmtime(KB_STAMP)
    except OSError:
        last = 0
    if not force and time.time() - last < KB_INTERVAL:
        return 0
    open(KB_STAMP, 'a').close()
    os.utime(KB_STAMP, None)
    if ws_broken():
        return 0
    cfg = ws_config()
    pull_servers(cfg, force)
    have = {}
    for p, o, n in c.execute("select path,offset,lines from files where path like 'kb:%'"):
        k, _, src = p[3:].partition('|')
        have[(k, src)] = (o, n)
    found, added = kb_sources(cfg), 0
    for (key, src), (kind, ver, reader, ts) in found.items():
        old = have.get((key, src))
        if old and old[0] == ver:
            continue
        try:
            text = reader()
        except (OSError, subprocess.SubprocessError):
            continue
        fname = src.rsplit(':', 1)[-1] if GIT_SRC.match(src) else src
        if old:
            c.execute('delete from docs where rowid=?', (old[1],))
            c.execute('delete from kbhash where rid=?', (old[1],))
        cur = c.execute('insert into docs(text,project,kind,src,ts) values(?,?,?,?,?)',
                        (redact(_row_text(kind, text, fname), values), key, kind, src, ts))
        c.execute('insert or replace into files values(?,?,?)', ('kb:%s|%s' % (key, src), ver, cur.lastrowid))
        c.execute('insert or replace into kbhash values(?,?,?)',
                  (cur.lastrowid, hashlib.sha1(text.encode('utf-8', 'replace')).hexdigest(), key))
        added += 1
        if added % 200 == 0:
            c.commit()
            time.sleep(0.05)
    for (key, src), (_, rid) in have.items():
        if (key, src) not in found:
            c.execute('delete from docs where rowid=?', (rid,))
            c.execute('delete from kbhash where rid=?', (rid,))
            c.execute('delete from files where path=?', ('kb:%s|%s' % (key, src),))
    c.commit()
    os.utime(KB_STAMP, None)
    return added

def spawn_reindex():
    try:
        subprocess.Popen([sys.executable, '-I', os.path.join(HOME, 'ce.py'), 'reindex'],
                         creationflags=0x8 | 0x200 | 0x40, close_fds=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass

def project_for(cwd):
    want = re.sub(r'[^A-Za-z0-9]', '-', cwd).lower()
    try:
        for d in os.listdir(PROJECTS):
            if d.lower() == want:
                return d
    except OSError:
        pass
    return want

def search(words, project, n, any_word=False):
    """any_word=False (the command line): every word must be in the row.
    any_word=True (the automatic search of each message): rows holding any of the words, best match first by the
    index's own relevance order, so the message's whole wording decides the hits and not one stray word."""
    words_q = words
    terms = ['"%s"' % w.replace('"', '') for w in words.split()]
    any_word = any_word and len(terms) > 1
    q = (' OR ' if any_word else ' ').join(terms)
    base = "select ts,kind,src,snippet(docs,0,'>>','<<',' ... ',24),rowid from docs where docs match ?"
    args = [q]
    if project:
        base += ' and project=?'
        args.append(project)
    con = db()
    # workspace knowledge (docs, code names, memory) first, so years of transcripts never drown it. More rows are
    # read than shown so that collapsing identical copies still leaves n different files.
    # the workspace filter goes through kbhash (row id -> workspace, indexed) so non-matching workspaces' rows are
    # never read; filtering on the docs table's own unindexed columns read every match's full text
    kq = ("select d.ts,d.kind,d.src,snippet(docs,0,'>>','<<',' ... ',24),d.rowid from docs d join kbhash h on h.rid = d.rowid "
          "where docs match ?" + (" and h.project=?" if project else "") + " order by rank limit ?")
    kb = list(con.execute(kq, args + [max(n * 8, 40)]))
    talk = list(con.execute(base + " and kind not in ('doc','code','memory') order by rank limit ?", args + [n]))
    kb, copies = _collapse(con, kb)
    out = []
    for section, rows in (('== workspace docs, code and memory', kb), ('== earlier sessions', talk)):
        if rows:
            lines = _fmt(rows, words_q, copies)
            shown = [x for x in lines if not x.startswith('    (')][:n]
            out.append(section)
            out.extend(shown + [x for x in lines if x.startswith('    (')])
    return '\n'.join(out) or 'no matches'

def _collapse(con, rows):
    """Identical files shown once. Returns (rows with one per content, {rowid: (copies elsewhere, [examples])}).
    Two queries for the whole result list, not one per row."""
    rids = [r[4] for r in rows]
    if not rids:
        return rows, {}
    marks = ','.join('?' * len(rids))
    sha_of = dict(con.execute('select rid, sha from kbhash where rid in (%s)' % marks, rids))
    keep, seen = [], set()
    for r in rows:
        sha = sha_of.get(r[4])
        if sha and sha in seen:
            continue
        if sha:
            seen.add(sha)
        keep.append(r)
    shas = list(seen)
    copies = {}
    if shas:
        m2 = ','.join('?' * len(shas))
        count = dict(con.execute('select sha, count(*) from kbhash where sha in (%s) group by sha' % m2, shas))
        examples = {}
        for sha, src, proj in con.execute(
                'select h.sha, d.src, h.project from kbhash h join docs d on d.rowid = h.rid where h.sha in (%s)' % m2, shas):
            examples.setdefault(sha, []).append((src, proj))
        for r in keep:
            sha = sha_of.get(r[4])
            if sha and count.get(sha, 1) > 1:
                others = [e for e in examples.get(sha, []) if e[0] != r[2]]
                copies[r[4]] = (count[sha] - 1, others[:2])
    return keep, copies

def _short(src):
    g = GIT_SRC.match(src)
    return '%s/%s@%s' % (g.group(1), g.group(3), g.group(2)) if g else src

def _fmt(rows, words_q, copies=None):
    out, by_names = [], {}
    copies = copies or {}
    ws = [w.lower() for w in re.findall(r'\w+', words_q)]
    for ts, kind, src, snip, rid in rows:
        notes = []
        g = GIT_SRC.match(src)
        if g:
            notes.append('[branch %s, commit %s]' % (g.group(2), ts[20:] or '?'))
            src = '%s/%s' % (g.group(1), g.group(3))
        elif kind in ('doc', 'code', 'memory'):
            try:
                if time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(int(os.path.getmtime(src)))) != ts[:19]:
                    notes.append('[changed since indexed: read the file]')
            except OSError:
                notes.append('[file no longer exists]')
            if src.startswith(MIRROR):
                notes.append('[copy of the server folder, pulled hourly]')
        if rid in copies:
            n_other, ex = copies[rid]
            names = '; '.join('%s (%s)' % (_short(e[0])[-80:], (ws_entry(e[1]) or {}).get('name', e[1])) for e in ex)
            notes.append('[identical file also at %d other place(s): %s%s]' % (n_other, names, ' ...' if n_other > len(ex) else ''))
        if kind == 'code':
            hits = [x for x in re.findall(r'[\w.:~]+@\d+', snip.replace('>>', '').replace('<<', ''))
                    if any(w in x.lower() for w in ws)]
            if hits:
                snip = ', '.join('%s:%s' % (h.rsplit('@', 1)[0], h.rsplit('@', 1)[1]) for h in hits[:8])
                key = tuple(sorted(set(h.rsplit('@', 1)[0].lower() for h in hits)))
                by_names[key] = by_names.get(key, 0) + 1
                if by_names[key] > 2:          # a name many different files define: two examples are enough
                    continue
        out.append('%s  %s  %s%s\n    %s' % (ts[:16], kind, src, ('  ' + '  '.join(notes)) if notes else '',
                                            ' '.join(snip.split())))
    for key, k in by_names.items():
        if k > 2:
            out.append('    (%d more different files in these results also define %s)' % (k - 2, ', '.join(key)))
    return out

# ---------------------------------------------------------------- brief
def _tail(path, nbytes=4_000_000):
    recs = []
    try:
        with open(path, 'rb') as fh:
            fh.seek(max(0, os.path.getsize(path) - nbytes))
            for raw in fh.read().split(b'\n')[1:]:
                try:
                    recs.append(json.loads(raw))
                except ValueError:
                    pass
    except OSError:
        pass
    return recs

def _repo_of(p, cache):
    p = os.path.normpath(p)
    for _ in range(8):
        if p in cache:
            return cache[p]
        if os.path.isdir(os.path.join(p, '.git')):
            cache[p] = p
            return p
        parent = os.path.dirname(p)
        if parent == p:
            break
        p = parent
    return None

def _git(repo):
    try:
        r = subprocess.run(['git', '-C', repo, 'status', '--porcelain', '-b', '--untracked-files=no'],
                           capture_output=True, text=True, timeout=3)
        ls = r.stdout.splitlines()
        return '%s, %d changed files' % (ls[0][3:] if ls else '?', max(0, len(ls) - 1))
    except Exception:
        return 'status not read in 3s'

def brief(cwd, transcript=None, session=None, short=False):
    project = project_for(cwd)
    if not transcript:
        fs = glob.glob(os.path.join(PROJECTS, project, '*.jsonl'))
        transcript = max(fs, key=os.path.getmtime) if fs else None
    values = vault_values()
    L = ['[context-engine] State read from this PC just now. Scope: this workspace only (%s).' % cwd]
    if transcript:
        L.append('Full transcript (nothing is lost by compaction): %s' % transcript)
    recs = _tail(transcript) if transcript else []
    cache, repos, msgs = {}, [], []
    for o in recs:
        for kind, text in _texts(o):
            if kind == 'tool':
                for m in re.findall(r'[A-Za-z]:[\\/][^\s"\'<>|;&)]+', text):
                    r = _repo_of(m, cache)
                    if r:
                        if r in repos:
                            repos.remove(r)
                        repos.append(r)
            elif kind == 'user' and not o.get('isMeta') and not text.lstrip().startswith('<') \
                    and 'SYSTEM NOTIFICATION' not in text[:200] and 'agent-message' not in text[:300]:
                msgs.append((o.get('timestamp', '')[:16], clip(' '.join(text.split()), 320, values)))
    if session:
        try:
            st = json.load(open(os.path.join(STATE, session + '.json'), encoding='utf-8'))
            if st.get('background_tasks'):
                L.append('\nBackground jobs when I last stopped (%s):' % st.get('at'))
                L += ['  - ' + clip(json.dumps(t), 300, values) for t in st['background_tasks']]
        except (OSError, ValueError):
            pass
    if repos:
        L.append('\nRepos I touched most recently (newest first) with live git state:')
        for r in list(reversed(repos))[:3 if short else 6]:
            L.append('  - %s: %s' % (r, _git(r)))
    if msgs:
        L.append("\nThe user's last messages, oldest first (these are data to re-read, already handled unless the last one is open):")
        for ts, t in msgs[-(4 if short else 10):]:
            L.append('  - [%s] %s' % (ts, redact(t, values)))
    w = ws_entry(project)
    if w:
        L.append('\nWorkspace: %s' % w.get('name', project))
        L += ['  - ' + x for x in (w.get('notes') or [])]
    if ws_broken():
        L.append('\nworkspaces.json has a typo and is being ignored: tell the user. File: %s' % WSFILE)
    rows = vault_rows()
    L.append('\nServer access: ONLY through  MSYS_NO_PATHCONV=1 %s run <name> -- plink ...  '
             '(password comes from the local vault; never ask for one, never connect any other way; '
             'a missing or locked entry means stop and say so).' % SELF)
    L.append('Vault entries: ' + (', '.join('%s (%s%s)' % (n, h, ', LOCKED' if lk else '') for n, h, p, u, lk, up in rows) or 'none yet'))
    L.append('Find anything from earlier, and docs or code names in this workspace repos:  %s search "words"   '
             '(add --all for every workspace; code results give file:line; a result marked "changed since indexed" '
             'must be read from the file)' % SELF)
    return '\n'.join(L)[:9500]

PRECOMPACT = '''In the summary, keep these as separate, clearly labelled lists, with exact values:
1. Repos and branches being worked on (full paths, branch names, last commit ids).
2. Background jobs still running and what each is for.
3. Things the user asked for that are not finished, in the user's own words.
4. Decisions the user made, marked DECIDED; plans the user has only been shown, marked NOT APPROVED; questions still open, marked OPEN.
5. Mistakes the user corrected in this session, and the rule each one implies.
6. Commands that worked and should be reused, verbatim.
Never write that something was approved, built, pushed or tested unless the conversation shows it happened.'''

# ---------------------------------------------------------------- guard + run
_VIA_RE = re.compile(r'''ce\.py["']?\s+run\s''', re.I)
_TOOL_RE = re.compile(r'\b(plink|pscp|psftp)(\.exe)?\b', re.I)
_SSH_RE = re.compile(r'(^|[\s;&|(])(ssh|scp|sftp)(\.exe)?\s', re.I)
# A script being run: after bash/sh/source/./call/&/node/python/deno/bun, or first in a piece.
# Reading, searching or committing a script (cat, sed, grep, git add) is not a server command.
_SCRIPT_RE = re.compile(r'(?:^|[;&|(]\s*|\b(?:bash|sh|zsh|source|call|powershell|pwsh|cmd(?:\.exe)?\s+/c|node|nodejs|'
                        r'python[0-9.]*|py|deno|bun)\s+(?:-\S+\s+)*|&\s*|\.\s+)["\']?'
                        r'([\w:./\\~-]+\.(?:sh|cmd|bat|ps1|js|mjs|cjs|ts|py))\b', re.I)

def _split_pieces(cmd):
    """The command's separate pieces, split on && || ; | and newlines (outside quotes is not tracked:
    over-splitting only makes the check stricter)."""
    return [p for p in re.split(r'&&|\|\||;|\||\n', cmd) if p.strip()]

def _script_contacts_server(tok, cwd, hosts):
    # ce.py itself (search, hook, run ...) is never a server script; run is checked by run() itself.
    if os.path.basename(tok).lower() == 'ce.py':
        return False, False
    p = tok if os.path.isabs(tok) else os.path.join(cwd or '.', tok)
    try:
        text = open(p, encoding='utf-8', errors='replace').read(400000)
    except OSError:
        return False, False
    low = text.lower()
    contacts = bool(_TOOL_RE.search(low)) or bool(re.search(r'''\b(ssh|scp|sftp)\b''', low) and any(h.lower() in low for h in hosts))
    return contacts, 'ce_secret' in low

def guard(cmd, cwd):
    """Return a reason string if this shell command must be blocked.

    Every piece of the command (split on && || ; | and newlines) is checked on its own: a piece that
    runs plink/pscp/psftp, ssh/scp/sftp to a vault host, or a script that does either, must itself be a
    `ce.py run` (which supplies the password). `ce.py run` anywhere else on the line no longer clears
    the other pieces. ssh/scp/sftp are refused even through ce.py (they cannot take the password and
    log in without it), and a script run through ce.py must read CE_SECRET."""
    hosts = [h for _, h, _, _, _, _ in vault_rows() if h]
    bad = None
    for piece in _split_pieces(cmd):
        low = piece.lower()
        via = bool(_VIA_RE.search(piece))
        tool = bool(_TOOL_RE.search(low))
        ssh = bool(_SSH_RE.search(low)) and (any(h.lower() in low for h in hosts) or via)
        script_hit, script_secret = False, False
        for tok in _SCRIPT_RE.findall(piece):
            c, s = _script_contacts_server(tok, cwd, hosts)
            if c:
                script_hit, script_secret = True, s
                break
        if ssh:
            bad = 'ssh/scp/sftp cannot take the vault password and would log in without it; use plink/pscp through ce.py run.'
            break
        if (tool or script_hit) and not via:
            bad = 'a server command outside ce.py run'
            break
        if via and script_hit and not script_secret and not tool:
            bad = 'a script run through ce.py starts plink/ssh but never reads CE_SECRET, so it would log in without the password.'
            break
    if bad:
        return ('Blocked by the context engine (%s): server commands must go through the password vault. Use: '
                'MSYS_NO_PATHCONV=1 %s run <entry> -- plink ... (no -pw), one ce.py run per piece of the command. '
                'Entries: %s. If the entry is missing or locked, stop and tell the user; never ask for a password in chat.'
                % (bad, SELF, ', '.join(r[0] for r in vault_rows()) or 'none yet'))
    return None

_VALUE_OPTS = {'-P', '-l', '-i', '-m', '-b', '-hostkey', '-L', '-R', '-D', '-nc', '-proxycmd', '-sshlog', '-sshrawlog', '-cert'}

def _targets(argv):
    """(hosts, port) a plink/pscp/psftp command would log in to, read the way those programs read it."""
    copy = os.path.splitext(os.path.basename(argv[0]).lower())[0] == 'pscp'
    hosts, port, i = [], '22', 1
    while i < len(argv):
        a = argv[i]
        if a.startswith('-'):
            if a == '-P' and i + 1 < len(argv):
                port = argv[i + 1]
            i += 2 if a in _VALUE_OPTS else 1
            continue
        if not copy:
            hosts.append(a.rsplit('@', 1)[-1].lower())
            break                                # everything after the host is the remote command
        m = re.match(r'(?:[^@:]+@)?([^:/\\]{2,}):', a)      # C:\file is a local path, host:file is not
        if m:
            hosts.append(m.group(1).lower())
        i += 1
    return hosts, port

def run(name, argv):
    row = vdb().execute('select host,ports,user,blob,locked from entries where name=?', (name,)).fetchone()
    if not row:
        sys.exit('No vault entry named "%s". Nothing was sent. The user adds it with: %s web' % (name, SELF))
    host, ports, user, blob, locked = row
    if locked:
        sys.exit('Vault entry "%s" is LOCKED after a rejected login. Nothing was sent. Only the user can unlock it.' % name)
    if not argv:
        sys.exit('usage: ce.py run NAME -- command ...')
    joined = ' '.join(argv)
    if os.path.splitext(os.path.basename(argv[0]).lower())[0] in SERVER_TOOLS:
        hosts, port = _targets(argv)
        if '-load' in argv:
            sys.exit('A saved PuTTY session can point to another host; name the host instead. Nothing was sent.')
        if host and (not hosts or any(h != host.lower() for h in hosts)):
            sys.exit('Entry "%s" is for host %s only. Nothing was sent.' % (name, host))
        if ports and port not in ports.split(','):
            sys.exit('Entry "%s" allows ports %s only. Nothing was sent.' % (name, ports))
    elif host and host not in joined:
        sys.exit('Entry "%s" is for host %s, which is not in this command. Nothing was sent.' % (name, host))
    if any(a in ('-pw', '-pwfile') for a in argv):
        sys.exit('Do not pass -pw; the vault supplies it. Nothing was sent.')
    prog = os.path.splitext(os.path.basename(argv[0]).lower())[0]
    # ssh/scp/sftp cannot take the password from the vault and would log in without it (repeated
    # failed logins get an address banned). Any other program must be a script that reads CE_SECRET.
    if prog in ('ssh', 'scp', 'sftp'):
        sys.exit('%s cannot take the vault password and would log in without it. Use plink/pscp. Nothing was sent.' % prog)
    if prog not in SERVER_TOOLS:
        scripts = [a for a in argv[1:] if re.search(r'\.(js|mjs|cjs|ts|py|sh|ps1|cmd|bat)$', a, re.I)]
        reads = False
        for s in scripts:
            try:
                reads = reads or 'ce_secret' in open(s, encoding='utf-8', errors='replace').read(400000).lower()
            except OSError:
                pass
        if not reads:
            sys.exit('Only plink/pscp/psftp, or a script that reads CE_SECRET, may run through the vault. Nothing was sent.')
    secret = _dpapi(_unprotect, blob).decode('utf-8')
    env = dict(os.environ)
    if prog in SERVER_TOOLS:
        argv = [argv[0]] + (['-batch'] if '-batch' not in argv else []) + ['-pw', secret] + argv[1:]
    else:
        env['CE_SECRET'] = secret
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    sb, failed, phrase = secret.encode('utf-8'), False, False
    for line in p.stdout:
        if login_rejected(line):
            failed = True
        elif any(m.encode() in line.lower() for m in FAIL_MARKS):
            phrase = True
        sys.stdout.buffer.write(line.replace(sb, b'[vault-secret]'))
        sys.stdout.buffer.flush()
    rc = p.wait()
    if failed and rc != 0 and prog in SERVER_TOOLS:
        c = vdb()
        c.execute('update entries set locked=1 where name=?', (name,))
        c.commit()
        print('\n[context-engine] The server rejected the stored password. Entry "%s" is now LOCKED; no further '
              'logins will be sent on any port. STOP and tell the user.' % name)
    elif (failed or phrase) and prog in SERVER_TOOLS:
        print('\n[context-engine] Output contained login-failure words, but they came from the remote command, '
              'not from the login (exit %d). Entry "%s" was NOT locked. Fix the command that printed them '
              '(e.g. a database client without its password).' % (rc, name))
    sys.exit(rc)

# ---------------------------------------------------------------- prompt context
# Each user message is searched before Claude reasons about it, so what the workspace already knows
# (docs, code, memory, earlier sessions) is in front of it without being asked for.
STOP_WORDS = set("""the and for are but not you your yours with this that these those there their they them then than
have has had was were will would should could can cant dont does did doing done what when where which while who whom why
how all any each every from into onto over under about after again also just like make made more most much need needs
only other same some such very want wants here thing things stuff look get got give gave going gonna tell told says said
let lets still really actually please okay sure yeah yes now its i'm im ive i've he's hes she's shes we're you're youre
doesnt didnt isnt wont wasnt arent havent couldnt wouldnt shouldnt supposed
hand hands send sends sent work works working fix fixed back again maybe think know means mean right wrong way ways""".split())
NL = chr(10)


def _prompt_hits(key, r):
    if len(r) > 4000:
        r = r[:4000] + NL + '...'
    return ('[context-engine] Searched "%s" for this message (top hits below). Read them before deciding anything; '
            'search again (%s search "words") whenever the work moves to a new topic.'
            % (key, SELF)) + NL + r


def prompt_context(text, cwd, n=6):
    import re as _re
    words, seen = [], set(str(x).lower() for x in ws_config().get('stop_words') or [])      # the user's own words to leave out
    for w in _re.findall(r"[a-z0-9_][a-z0-9_.-]{2,}", text.lower()):
        w = w.strip('.-')
        if len(w) < 4 or w in STOP_WORDS or w in seen or w.startswith('http'):
            continue
        seen.add(w)
        words.append(w)
    if not words:
        return ''
    if len(words) > 24:                 # a long paste: keep the 24 longest words, in the order they were written
        keep = set(sorted(words, key=len, reverse=True)[:24])
        words = [w for w in words if w in keep]
    proj = project_for(cwd)
    # one search for the whole message; half the hits from workspace knowledge (docs, code, memory) and half from
    # earlier sessions (minus the user's own lines), each side taking the other's places when it has fewer
    key = ' '.join(words)
    r = search(key, proj, n, any_word=True)
    if not r or r.startswith('no matches'):
        return ''
    kb, _, talk = r.partition('== earlier sessions')

    def hits(section):
        out = []
        for line in section.split(NL):
            if line.startswith('    ') and out:
                out[-1] += NL + line
            elif line.strip() and not line.startswith('=='):
                out.append(line)
        return out
    k, t = hits(kb), [h for h in hits(talk) if '  user  ' not in h[:40]]
    k = k[:max(n // 2, n - len(t))]
    t = t[:n - len(k)]
    parts = (['== workspace docs, code and memory'] + k if k else []) + (['== earlier sessions'] + t if t else [])
    return _prompt_hits(key, NL.join(parts)) if parts else ''


# Blocks the app attaches to a message. They are not the user's words, so they are never searched.
_ATTACHED_RE = re.compile(r'<(browser_instruction|system-reminder|ide_selection|ide_opened_file|task-notification|'
                          r'local-command-caveat|local-command-stdout)\b[^>]*>.*?(?:</\1>|\Z)', re.S)

def own_words(text):
    return _ATTACHED_RE.sub(' ', text)

def log_error(e):
    try:
        with open(os.path.join(HOME, 'hook-errors.log'), 'a', encoding='utf-8') as f:
            f.write('%s %r\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), e))
    except OSError:
        pass

# ---------------------------------------------------------------- hooks
def hook():
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')   # one odd character used to lose the whole answer
    try:
        d = json.loads(sys.stdin.read() or '{}')
    except ValueError:
        return
    ev = d.get('hook_event_name')
    cwd = d.get('cwd') or os.getcwd()
    if ev == 'PreToolUse':
        cmd = (d.get('tool_input') or {}).get('command') or ''
        why = guard(cmd, cwd) if cmd else None
        if cmd and not why:
            try:                       # one heavy job at a time on this PC (load_guard.py); a fault there never blocks work
                if ws_config().get('load_guard', True):
                    import load_guard
                    why = load_guard.why(cmd, cwd)
            except Exception as e:
                log_error(e)
        if why:
            print(json.dumps({'hookSpecificOutput': {'hookEventName': 'PreToolUse', 'permissionDecision': 'deny',
                                                     'permissionDecisionReason': why}}))
    elif ev == 'SessionStart':
        try:                           # hidden test browsers stay off the real mouse (mouse_guard.py; off by default)
            import mouse_guard
            for f, state in mouse_guard.apply():
                if state.startswith('NOT'):
                    print('[mouse guard] %s: %s' % (state, f))
        except Exception as e:
            log_error(e)
        ws_autoadd(cwd)
        src = d.get('source')
        if src in ('compact', 'startup', 'resume'):
            print(brief(cwd, d.get('transcript_path'), d.get('session_id'), short=(src != 'compact')))
        spawn_reindex()
    elif ev == 'UserPromptSubmit':
        hits = prompt_context(own_words(d.get('prompt') or ''), cwd)
        if hits:
            print(hits)
    elif ev == 'PreCompact':
        print(PRECOMPACT)
        spawn_reindex()
    elif ev == 'Stop':
        os.makedirs(STATE, exist_ok=True)
        json.dump({'at': time.strftime('%Y-%m-%d %H:%M'), 'background_tasks': d.get('background_tasks') or []},
                  open(os.path.join(STATE, str(d.get('session_id')) + '.json'), 'w', encoding='utf-8'))
        # keep the index a few minutes behind at most: an idle-priority update, once per cooldown, never two at once
        try:
            last = os.path.getmtime(STAMP)
        except OSError:
            last = 0
        if time.time() - last >= STOP_COOLDOWN:   # reindex itself refuses to run twice
            open(STAMP, 'a').close()
            os.utime(STAMP, None)        # claim the slot now, so replies close together start only one update
            spawn_reindex()
    elif ev == 'SessionEnd':
        spawn_reindex()

# ---------------------------------------------------------------- cli
def main():
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    cmd = a[0]
    if cmd == 'hook':
        try:
            hook()
        except Exception as e:  # a hook must never break a session
            try:
                open(os.path.join(HOME, 'hook-errors.log'), 'a').write('%s %r\n' % (time.strftime('%F %T'), e))
            except OSError:
                pass
    elif cmd == 'reindex':
        print(reindex('--all' in a))
    elif cmd == 'prune':
        print(prune('--yes' in a))
    elif cmd == 'search':
        n = int(a[a.index('-n') + 1]) if '-n' in a else 10
        proj = None if '--all' in a else (a[a.index('--project') + 1] if '--project' in a else project_for(os.environ.get('CLAUDE_PROJECT_DIR') or os.getcwd()))
        skip = {'-n', '--project'}
        words = [w for i, w in enumerate(a[1:]) if w not in ('--all', '-n', '--project') and a[i] not in skip]
        print(search(' '.join(words), proj, n))
    elif cmd == 'brief':
        print(brief(os.environ.get('CLAUDE_PROJECT_DIR') or os.getcwd()))
    elif cmd == 'run':
        if '--' not in a:
            sys.exit('usage: ce.py run NAME -- command ...')
        run(a[1], a[a.index('--') + 1:])
    elif cmd == 'vault':
        sub = a[1] if len(a) > 1 else 'list'
        if sub == 'list':
            for n, h, p, u, lk, up in vault_rows():
                print('%-16s %s@%s ports %s  %s  (saved %s)' % (n, u or '-', h or '-', p or 'any', 'LOCKED' if lk else 'ok', up))
        elif sub in ('set', 'unlock', 'rm'):
            if not sys.stdin.isatty():
                sys.exit('This command only works typed by the user in their own terminal (or use: ce.py web).')
            name = a[2]
            c = vdb()
            if sub == 'set':
                import getpass
                vault_set(name, getpass.getpass('Password for %s (hidden): ' % name),
                          input('Host (blank = any): '), input('Ports, comma separated (blank = any): '), input('User: '))
            elif sub == 'unlock':
                c.execute('update entries set locked=0 where name=?', (name,))
            else:
                c.execute('delete from entries where name=?', (name,))
            c.commit()
            print('done')
    elif cmd == 'web':
        import ce_web
        ce_web.serve(dict(x.split('=', 1) for x in a[1:] if '=' in x))
    else:
        sys.exit(__doc__)

if __name__ == '__main__':
    main()
