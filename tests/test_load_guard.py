# Tests for load_guard.py and the attached-text filter. Starts nothing heavy.
# Run: python tests/test_load_guard.py
import os, sys, tempfile, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import load_guard as g

tmp = tempfile.mkdtemp().replace('\\', '/')
def f(name, text):
    p = tmp + '/' + name
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, 'w').write(text)
    return p
f('play.js', "const pup=require('./chrome.cjs');pup.launch({headless:'new'})")
f('small.js', "console.log(1)")
f('pairs.sh', "S=%s; cd $S\nfor i in 1 2; do timeout 160 nice -n 10 node play.js > x.log 2>&1; done" % tmp)
f('light.sh', "node small.js\n")
f('test/run.js', "")
T = [
    ('npm test', 1), ('cd %s && nice -n 10 npm test 2>&1 | tail -5' % tmp, 1), ('npm run test:e2e -- full-1', 1),
    ('node play.js', 1), ('SG=1 timeout 60 nice -n 10 node play.js > a.txt 2>&1', 1), ('for i in 1 2; do node play.js; done', 1),
    ('bash pairs.sh', 1), ('bash "%s/pairs.sh"' % tmp, 1), ('S=%s; node "$S/play.js" 5' % tmp, 1), ('node test/run.js', 1),
    ('node --test --test-concurrency=2 test/*.test.js', 1), ('node tools/run-gates.js', 1), ('node eval/load.js 5', 1),
    ('msbuild x.sln /m', 1), ('cmd //c "msbuild x.sln"', 1), ('cmake --build . -j12', 1), ('docker build -t x .', 1),
    ('docker compose up -d --build', 1), ('ninja', 1),
    ('node small.js', 0), ('bash light.sh', 0), ('node --check play.js', 0), ('node --test test/one.test.js', 0),
    ('cat play.js', 0), ('grep -n "npm test" notes.md', 0), ('git commit -m "fix npm test"', 0), ('ninja -n', 0),
    ('ninja -t targets all', 0), ('echo "x; npm test"', 0), ('docker logs build', 0), ('npm install', 0), ('ls', 0),
    ('MSYS_NO_PATHCONV=1 python C:/context-engine/ce.py run server -- tool -batch deploy@host "cd /x && ninja -j12; npm test"', 0),
    ("cat > a.sh <<'E'\nnpm test\nE", 0),
]
bad = 0
def ck(name, ok):
    global bad
    bad += not ok
    print('ok  ' if ok else 'FAIL', name[:110].replace('\n', ' / '))
for c, want in T:
    ck(('heavy: ' if want else 'light: ') + c, bool(g.heavy(c, tmp)) == bool(want))

g.CLAIM = tmp + '/claim'
real_running, real_cpu = g.running, g.cpu
g.running, g.cpu = lambda: [(42, 'npm test')], lambda: 10
ck('refused while another runs', '42' in (g.why('node play.js', tmp) or ''))
ck('light work still allowed then', g.why('ls', tmp) is None)
g.running, g.cpu = lambda: [], lambda: 95
ck('refused on a busy processor', '95%' in (g.why('node play.js', tmp) or ''))
g.cpu = lambda: 10
ck('allowed when free', g.why('node play.js', tmp) is None)
ck('second start in the same moment refused', g.why('node play.js', tmp) is not None)
os.utime(g.CLAIM, (time.time() - 60,) * 2)
ck('allowed again later', g.why('node play.js', tmp) is None)
t = time.time(); real_running(); ck('looking takes under 2 s (%.2f)' % (time.time() - t), time.time() - t < 2)
ck('processor reading is a percentage', 0 <= real_cpu(0.2) <= 100)

import ce
w = ce.own_words('my cursor is stuck\n<browser_instruction>\nmcp__chrome__navigate tools\n</browser_instruction> now')
ck('attached browser text is not searched', 'cursor is stuck' in w and 'now' in w and 'mcp__' not in w)
ck('own words unchanged', ce.own_words('a < b and <b>x</b>') == 'a < b and <b>x</b>')
print('%d failed' % bad)
sys.exit(1 if bad else 0)
