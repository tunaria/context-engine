# Tests for what reaches the search index: secrets, long chats, deleted chats. Run: python tests/test_index.py
# Uses a temporary folder and made-up secrets. It does not touch your real chats or index.
import importlib.util, json, os, sys, tempfile, time, tracemalloc

spec = importlib.util.spec_from_file_location('ce', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'ce.py'))
ce = importlib.util.module_from_spec(spec)
sys.argv = ['ce.py']
spec.loader.exec_module(ce)
box = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
tmp = box.name
ce.PROJECTS = os.path.join(tmp, 'projects')
ce.IDX = os.path.join(tmp, 'index')
ce.DB, ce.LOCK = os.path.join(ce.IDX, 'ce.db'), os.path.join(ce.IDX, 'reindex.lock')
ce.STAMP, ce.KB_STAMP = os.path.join(ce.IDX, 'reindex.last'), os.path.join(ce.IDX, 'kb.last')
ce.SRV_STAMP, ce.WSFILE = os.path.join(ce.IDX, 'servers.last'), os.path.join(tmp, 'workspaces.json')
ce.VAULT, ce.MIRROR = os.path.join(tmp, 'vault.db'), os.path.join(tmp, 'mirror')
chats = os.path.join(ce.PROJECTS, 'C--demo')
os.makedirs(chats)

fail = 0
def check(name, ok, note=''):
    global fail
    fail += not ok
    print(('PASS ' if ok else 'FAIL ') + name + ('' if ok else '  ' + str(note)))

F = 'A1b2C3d4E5f6G7h8I9j0'
BODY = 'QmFkZXhhbXBsZQ+/x9QmFkZXhhbXBsZQ+/x9'
PEM = '-----BEGIN RSA PRIVATE KEY-----\n' + (BODY + '\n') * 100 + '-----END RSA PRIVATE KEY-----'

# ---- secrets that must go, and the part of each that must not be left
for name, text, secret in [
    ('PASSWORD= without quotes', 'export DB_PASSWORD=Zq9made(up)77 && run', 'Zq9made'),
    ('password: line without quotes', 'user: bob\n  password: Zq9made-up77\nport: 22', 'Zq9made'),
    ('Anthropic key', 'key sk-ant-api03-' + F * 3 + ' end', F),
    ('OpenAI key', 'sk-proj-' + F * 2, F),
    ('Hugging Face token', 'hf_' + F + 'abcdefghijklmn', F),
    ('bearer header', "curl -H 'Authorization: Bearer " + F + "zz' x", F),
    ('cookie header', 'Cookie: theme=dark; session=' + F, F),
    ('whole private key', PEM, BODY),
    ('private key with no END line', PEM[:1000], BODY),
    ('private key in numbered lines', '\n'.join('%6d\t%s' % (i, x) for i, x in enumerate(PEM[:1000].split('\n'), 1)), BODY),
    ('private key with written line ends', json.dumps(PEM[:1000]), BODY),
    ('PuTTY key', 'Private-Lines: 14\n' + (BODY + '\n') * 14 + 'Private-MAC: 00', BODY),
]:
    got = ce.redact(text)
    check('removed: ' + name, secret not in got, got[:200])

# ---- ordinary text that must stay
for text in ['Set the password: it must have ten characters.', 'PASSWORD=$SITE_PW ./run.sh', 'PASSWORD=<your password>',
             'max_tokens=4096 and token = tokens.next()', 'Cookie: a small file a site stores.']:
    check('kept: ' + text[:45], ce.redact(text) == text, ce.redact(text))
got = ce.redact('The header -----BEGIN PRIVATE KEY----- starts the file and the rest of this page stays searchable.')
check('a page that only names the key header keeps its text', got.endswith('starts the file and the rest of this page stays searchable.'), got)
start = time.time()
for s in ('my-password-token-' * 3600, '-----BEGIN PRIVATE KEY-----' * 2400, 'A' * 65536):
    ce.redact(s)
check('awkward text is still cleaned quickly', time.time() - start < 5, time.time() - start)

for name, skipped in [('service API key.txt', True), ('apikeys.md', True), ('site_cookie.txt', True), ('notes.txt', False),
                      ('cookie_banner.js', False), ('keyboard.md', False)]:
    check('file name %s %s' % (name, 'skipped' if skipped else 'read'), bool(ce.SECRET_NAME.search(name)) == skipped)

# ---- chats
def rec(text, kind='text'):
    b = {'type': 'text', 'text': text} if kind == 'text' else {'type': 'tool_result', 'content': text}
    return json.dumps({'type': 'user', 'timestamp': '2026-01-01T00:00:00Z', 'message': {'content': [b]}}) + '\n'

def stored():
    c = ce.db()
    try:
        return c.execute('select text, src, kind from docs order by rowid').fetchall()
    finally:
        c.close()

a, b = os.path.join(chats, 'a.jsonl'), os.path.join(chats, 'b.jsonl')
with open(a, 'w', encoding='utf-8', newline='') as fh:
    fh.write(rec('first alpha') + '\n' + rec('log ' * 300 + PEM, 'result') + 'not json\n' + rec('third alpha')[:-20])
with open(b, 'w', encoding='utf-8', newline='') as fh:
    fh.write(rec('only bravo'))
ce.reindex()
rows = stored()
check('a line still being written waits', len(rows) == 3, len(rows))
check('no key text from long output', not any('QmFkZXhh' in r[0] for r in rows))
check('output is cut to its limit', max(len(r[0]) for r in rows if r[2] == 'result') <= 1500)
with open(a, 'a', encoding='utf-8', newline='') as fh:
    fh.write(rec('third alpha')[-20:])
ce.reindex()
ce.reindex()
rows = stored()
check('the finished line is added once', [r[0] for r in rows].count('third alpha') == 1 and len(rows) == 4, len(rows))
check('line numbers are right', [r[1].rsplit('#', 1)[1] for r in rows if r[0] == 'third alpha'] == ['4'], rows[-1][1])

# ---- an interrupted run goes on without doubles
ce.BATCH = 10
c = os.path.join(chats, 'c.jsonl')
with open(c, 'w', encoding='utf-8', newline='') as fh:
    fh.writelines(rec('charlie %d' % i) for i in range(35))
real, calls = ce._texts, [0]
def breaks(o):
    calls[0] += 1
    if calls[0] == 26:
        raise KeyboardInterrupt
    return real(o)
ce._texts = breaks
try:
    ce.reindex()
except KeyboardInterrupt:
    pass
ce._texts = real
part = sum(r[0].startswith('charlie') for r in stored())
ce.reindex()
got = [r[0] for r in stored() if r[0].startswith('charlie')]
check('interrupted run kept its finished part', part == 20, part)
check('the next run adds the rest, no doubles', got == ['charlie %d' % i for i in range(35)], len(got))

# ---- memory use does not follow the file size
ce.BATCH = 2000
big = os.path.join(chats, 'big.jsonl')
line = json.dumps({'type': 'progress', 'data': 'x' * 100000}) + '\n'
with open(big, 'w', encoding='utf-8', newline='') as fh:
    for _ in range(600):
        fh.write(line)
tracemalloc.start()
ce.reindex()
peak = tracemalloc.get_traced_memory()[1]
tracemalloc.stop()
check('60 MB chat read in under 10 MB', peak < 10e6, peak)

# ---- rows stored by an older version are cleaned once
con = ce.db()
con.execute("insert into docs(text,project,kind,src,ts) values(?,?,?,?,?)", ('old hf_' + F + 'abcdefghijklmn', 'C--demo', 'user', b + '#9', ''))
con.execute('pragma user_version=0')
con.commit()
con.close()
ce.reindex()
check('old rows are cleaned', not any(F in r[0] for r in stored()) and any(r[0] == 'old [redacted]' for r in stored()))
data = open(ce.DB, 'rb').read()
check('nothing of it is left in the index file', F.encode() not in data and F.lower().encode() not in data)
check('search still works after it', 'bravo' in ce.search('bravo', 'C--demo', 5))

# ---- deleted chats
n = len(stored())
os.rename(b, os.path.join(tmp, 'moved.jsonl'))   # gone from the chat folder
ce.reindex()
check('a deleted chat is never removed by itself', len(stored()) == n)
check('prune only counts', ce.prune().startswith('1 deleted chats, 2 pieces') and len(stored()) == n, ce.prune())
ce.prune(True)
check('prune --yes removes that chat only', len(stored()) == n - 2 and not any('bravo' in r[0] for r in stored()), len(stored()))
keep, ce.PROJECTS = ce.PROJECTS, os.path.join(tmp, 'missing')
check('prune does nothing when the chat folder is missing', 'nothing changed' in ce.prune(True) and len(stored()) == n - 2)
ce.PROJECTS = keep

print('%d failed' % fail)
sys.exit(1 if fail else 0)
