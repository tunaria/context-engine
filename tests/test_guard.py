# Tests for ce.py's server-command guard (the PreToolUse hook). Run: python tests/test_guard.py
import importlib.util, os, sys, tempfile

spec = importlib.util.spec_from_file_location('ce', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'ce.py'))
ce = importlib.util.module_from_spec(spec)
sys.argv = ['ce.py']
spec.loader.exec_module(ce)
ce.vault_rows = lambda: [('server', '192.0.2.10', '22,2222', 'deploy', 0, '')]

tmp = tempfile.mkdtemp()
def script(name, text):
    p = os.path.join(tmp, name)
    open(p, 'w').write(text)
    return p

raw_js = script('raw.js', "require('child_process').spawn('plink', ['deploy@192.0.2.10'])")
ok_py = script('ok.py', "import os\npw=os.environ['CE_SECRET']\n# plink -pw pw deploy@192.0.2.10")
plain_js = script('plain.js', "console.log('hello')")

CE = 'MSYS_NO_PATHCONV=1 python C:/context-engine/ce.py run server -- '
cases = [
    ('raw plink', 'plink -batch -P 22 deploy@192.0.2.10 uptime', True),
    ('plink through ce.py', CE + 'plink -batch -P 22 deploy@192.0.2.10 uptime', False),
    ('two ce.py runs chained', CE + 'pscp a deploy@192.0.2.10:/tmp/a && ' + CE + 'plink -batch -P 22 deploy@192.0.2.10 x', False),
    ('raw plink chained after a ce.py run', CE + 'pscp a deploy@192.0.2.10:/tmp/a && plink -batch -P 22 deploy@192.0.2.10 x', True),
    ('raw plink after ; ', 'echo hi; plink deploy@192.0.2.10', True),
    ('ssh to the host', 'ssh deploy@192.0.2.10 uptime', True),
    ('ssh through ce.py', CE + 'ssh deploy@192.0.2.10 uptime', True),
    ('node script that starts plink', 'node ' + raw_js, True),
    ('python script with CE_SECRET through ce.py', CE + 'python ' + ok_py + ' 192.0.2.10', False),
    ('node script that starts plink through ce.py, no CE_SECRET', CE + 'node ' + raw_js + ' 192.0.2.10', True),
    ('harmless node script', 'node ' + plain_js, False),
    ('grep for plink in a file', 'grep -n plink ' + raw_js, True),  # mentions plink: still blocked (strict)
    ('git push', 'git push origin main', False),
]
fail = 0
for name, cmd, blocked in cases:
    got = ce.guard(cmd, tmp) is not None
    ok = got == blocked
    fail += not ok
    print(('PASS ' if ok else 'FAIL ') + name + ('' if ok else '  (blocked=%s)' % got))
print('%d failed' % fail)
sys.exit(1 if fail else 0)
