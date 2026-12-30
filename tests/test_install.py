# Installs a copy into a temporary, made-up Windows profile, uses every part of it, and uninstalls it.
# Your real Claude settings, chats and vault are not touched. Run: python tests/test_install.py
import json, os, shutil, sqlite3, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = tempfile.mkdtemp(prefix='ce-test-')
HOME, APP, WORK = os.path.join(T, 'user'), os.path.join(T, 'engine'), os.path.join(T, 'work', 'shop')
CL = os.path.join(HOME, '.claude')
ENV = {k: v for k, v in os.environ.items() if not k.startswith('CLAUDE')}
ENV['USERPROFILE'] = HOME
SECRET = 'made-up-Pa55word'
bad = 0


def ck(name, ok, info=''):
    global bad
    bad += not ok
    print('ok  ' if ok else 'FAIL', name, '' if ok else str(info)[:500])


def py(*a, stdin='', cwd=WORK):
    r = subprocess.run([sys.executable] + list(a), input=stdin, capture_output=True, text=True, encoding='utf-8',
                       errors='replace', env=ENV, cwd=cwd, timeout=120)
    return r.returncode, r.stdout + r.stderr


def ce(*a, **k):
    return py(os.path.join(APP, 'ce.py'), *a, **k)


def hook(event, **more):
    return ce('hook', stdin=json.dumps(dict(hook_event_name=event, cwd=WORK, session_id='s1', **more)))[1]


def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
    return path


shutil.copytree(ROOT, APP, ignore=shutil.ignore_patterns('.git', 'index', 'mirror', 'vault.db*', 'workspaces.json', '__pycache__'))
key = ''.join(c if c.isascii() and c.isalnum() else '-' for c in WORK)
chat = lambda text, kind='user': json.dumps({'type': kind, 'timestamp': '2026-01-02T03:04:05Z', 'message': {'content': text}}) + '\n'
old = put(os.path.join(CL, 'projects', key, 'old.jsonl'), chat('the walrus checkout bug was a rounding error', 'assistant') + chat('token: "abcdef123456789"'))
os.utime(old, (time.time() - 90 * 86400,) * 2)
put(os.path.join(CL, 'projects', key, 'memory', 'deploy.md'), 'Never deploy the pelican shop on a Friday.')
put(os.path.join(WORK, 'cart.py'), 'def flamingo_total(items):\n    return 1\n')
put(os.path.join(WORK, 'node_modules', 'x.md'), 'ostrich')
mine = {'theme': 'dark', 'hooks': {'Stop': [{'hooks': [{'type': 'command', 'command': 'my-own-hook'}]}]}}
SET, RULES = put(os.path.join(CL, 'settings.json'), json.dumps(mine)), put(os.path.join(CL, 'CLAUDE.md'), '# My rules\n\nBe kind.\n')
load = lambda: json.load(open(SET, encoding='utf-8'))

try:
    # no Claude folder: say so and create nothing
    moved = ENV['CLAUDE_CONFIG_DIR'] = os.path.join(T, 'moved')
    rc, out = py(os.path.join(APP, 'install.py'))
    ck('stops when the Claude folder is missing', rc != 0 and 'does not exist' in out and not os.path.exists(moved), out)
    # a moved Claude folder
    put(os.path.join(moved, 'projects', key, 'm.jsonl'), chat('the badger lives here', 'assistant'))
    rc, out = py(os.path.join(APP, 'install.py'))
    ck('a moved Claude folder is used', rc == 0 and moved in out and os.path.exists(os.path.join(moved, 'settings.json')), out)
    ck('its chats are found', 'badger' in ce('search', 'badger')[1])
    ck('the normal folder is not touched', load() == mine)
    del ENV['CLAUDE_CONFIG_DIR']
    shutil.rmtree(os.path.join(APP, 'index'))
    ce('reindex')                       # a normal update first: it skips old chats, the installer must still get them
    ck('a normal update skips old chats', 'no matches' in ce('search', 'walrus')[1])

    # broken settings: nothing may change
    put(SET, '{broken')
    rc, out = py(os.path.join(APP, 'install.py'))
    ck('stops on a broken settings file', rc != 0 and open(SET).read() == '{broken' and 'Be kind' in open(RULES).read(), out)
    put(SET, json.dumps(mine))

    rc, out = py(os.path.join(APP, 'install.py'))
    ck('installs', rc == 0 and 'Done' in out, out)
    d = load()
    ck('all six events hooked', len(d['hooks']) == 6, d)
    ck('own settings and hook kept', d['theme'] == 'dark' and 'my-own-hook' in json.dumps(d['hooks']['Stop']), d)
    ck('own rules kept, ours added', 'Be kind.' in open(RULES, encoding='utf-8').read() and '{CE}' not in open(RULES, encoding='utf-8').read())
    ck('copies saved first', len([f for f in os.listdir(CL) if '.bak-' in f]) == 2, os.listdir(CL))
    py(os.path.join(APP, 'install.py'))
    ck('installing twice adds nothing twice', load() == d and open(RULES, encoding='utf-8').read().count('rules: begin') == 1)

    ck('chat older than 7 days is found', 'walrus' in ce('search', 'walrus')[1])
    ck('memory note is found', 'deploy.md' in ce('search', 'pelican')[1])
    con = sqlite3.connect(os.path.join(APP, 'index', 'ce.db'))
    dump = ' '.join(r[0] for r in con.execute('select text from docs'))
    con.close()
    ck('a token in a chat is not stored', 'abcdef123456789' not in dump)

    # every hook event; one command is also started exactly as written in settings.json, from two shells
    out = hook('SessionStart', source='startup')
    ck('session start gives the summary', '[context-engine]' in out, out)
    ws = json.load(open(os.path.join(APP, 'workspaces.json'), encoding='utf-8'))['workspaces']
    ck('new workspace added itself', any(k.lower() == key.lower() for k in ws), ws)
    ce('hook', stdin=json.dumps(dict(hook_event_name='SessionStart', cwd=HOME, source='startup')))
    ck('home folder is never added', len(json.load(open(os.path.join(APP, 'workspaces.json'), encoding='utf-8'))['workspaces']) == 1)
    for _ in range(30):
        time.sleep(1)
        out = ce('reindex', '--all')[1]
        if 'already' not in out:
            break
    ck('code name is found with its line', 'flamingo_total:1' in ce('search', 'flamingo_total')[1], ce('search', 'flamingo_total')[1])
    ck('node_modules is skipped', 'no matches' in ce('search', 'ostrich')[1])
    wsf = os.path.join(APP, 'workspaces.json')
    good = open(wsf, encoding='utf-8').read()
    put(wsf, good[:-3])
    out = hook('SessionStart', source='startup')
    ck('a typo in workspaces.json is reported, the file is kept', 'has a typo' in out and open(wsf, encoding='utf-8').read() == good[:-3], out)
    put(wsf, good)
    out = hook('UserPromptSubmit', prompt='what about the walrus thing')
    ck('a message is searched', 'rounding' in out, out)
    cmd = d['hooks']['UserPromptSubmit'][0]['hooks'][0]['command']
    for shell in (['cmd', '/c', cmd], ['powershell', '-NoProfile', '-Command', cmd]):
        r = subprocess.run(shell, capture_output=True, text=True, encoding='utf-8', env=ENV, cwd=WORK)
        ck('reminder hook runs from ' + shell[0], 'How to work with me' in r.stdout, r.stdout + r.stderr)
    ck('compaction gets its list', 'separate, clearly labelled lists' in hook('PreCompact'))
    hook('Stop', background_tasks=[{'id': 'job7'}])
    ck('background jobs noted', 'job7' in open(os.path.join(APP, 'index', 'state', 's1.json')).read())
    hook('SessionEnd')

    # vault, with a made-up password and a made-up login tool; nothing goes over the network
    subprocess.run([sys.executable, '-c', 'import ce; ce.vault_set("demo", "%s", "192.0.2.10", "22", "deploy")' % SECRET], cwd=APP, env=ENV, check=True)
    ck('password is encrypted on disk', SECRET.encode() not in open(os.path.join(APP, 'vault.db'), 'rb').read())
    s = put(os.path.join(T, 'uses.py'), 'import os\nprint("got", os.environ["CE_SECRET"], len(os.environ["CE_SECRET"]))')
    out = ce('run', 'demo', '--', sys.executable, s, '192.0.2.10')[1]
    ck('script gets the password, output hides it', '[vault-secret] %d' % len(SECRET) in out and SECRET not in out, out)
    ck('raw server command refused', '"deny"' in hook('PreToolUse', tool_input={'command': 'plink deploy@192.0.2.10 uptime'}))
    ck('normal command allowed', hook('PreToolUse', tool_input={'command': 'git status'}).strip() == '')
    for what, args in (('wrong host', ['plink', 'deploy@192.0.2.99']), ('longer address', ['plink', 'deploy@192.0.2.100']),
                       ('right host only named in the remote command', ['plink', 'deploy@192.0.2.99', 'echo 192.0.2.10']),
                       ('second host in a copy', ['pscp', 'deploy@192.0.2.10:/a', 'deploy@192.0.2.99:/b']),
                       ('port not allowed', ['plink', '-P', '2222', 'deploy@192.0.2.10']), ('saved session', ['plink', '-load', 'x', '192.0.2.10'])):
        ck(what + ' refused', 'Nothing was sent' in ce('run', 'demo', '--', *args)[1])
    subprocess.run([sys.executable, '-c', 'import ce; ce.vault_set("other", "%s", "192.0.2.10", "2222", "deploy")' % SECRET], cwd=APP, env=ENV, check=True)
    ck('missing port counts as 22', 'allows ports' in ce('run', 'other', '--', 'plink', 'deploy@192.0.2.10')[1])
    for tool, args in (('plink', ['-ssh', '-P', '22', 'deploy@192.0.2.10', 'uptime']), ('pscp', ['-P', '22', 'C:\\a.txt', 'deploy@192.0.2.10:/tmp/a'])):
        good = put(os.path.join(T, 'ok', tool + '.cmd'), '@echo off\necho reached\n')
        ck('right host and port go through (%s)' % tool, 'reached' in ce('run', 'demo', '--', good, *args)[1])
    fake = put(os.path.join(T, 'plink.cmd'), '@echo off\necho Access denied\nexit /b 1\n')
    ck('rejected login locks the entry', 'now LOCKED' in ce('run', 'demo', '--', fake, '192.0.2.10')[1])
    ck('locked entry sends nothing', 'is LOCKED' in ce('run', 'demo', '--', fake, '192.0.2.10')[1])

    rc, out = py(os.path.join(APP, 'install.py'), 'uninstall')
    ck('uninstall gives back the old settings', load() == mine, load())
    ck('uninstall gives back the old rules', open(RULES, encoding='utf-8').read().strip() == '# My rules\n\nBe kind.', open(RULES).read())
    log = os.path.join(APP, 'hook-errors.log')
    ck('no hook errors', not os.path.exists(log), open(log).read() if os.path.exists(log) else '')

    # an update with git keeps everything that belongs to the user
    if shutil.which('git'):
        git = lambda d, *a: subprocess.run(['git', '-C', d, '-c', 'user.name=t', '-c', 'user.email=t@t', *a], capture_output=True, text=True, env=ENV)
        src, inst = os.path.join(T, 'repo'), os.path.join(T, 'clone')
        shutil.copytree(ROOT, src, ignore=shutil.ignore_patterns('.git', 'index', 'mirror', 'vault.db*', 'workspaces.json', '*.local.md', '__pycache__'))
        git(src, 'init', '-q'), git(src, 'add', '-A'), git(src, 'commit', '-qm', 'one')
        git(T, 'clone', '-q', src, inst)
        put(os.path.join(inst, 'rules', 'CLAUDE.local.md'), 'Rule of the heron. {CE}')
        put(os.path.join(inst, 'rules', 'reminder.local.md'), 'Remember the heron.')
        put(os.path.join(inst, 'mirror', 'x', 'a.sh'), 'echo')
        blocked, inside = os.path.join(T, 'scratch'), os.path.join(T, 'scratch', 'a')
        os.makedirs(inside)
        put(os.path.join(inst, 'workspaces.json'), json.dumps({'never_add': [blocked], 'stop_words': ['walrus'], 'workspaces': {}}))
        rc, out = py(os.path.join(inst, 'install.py'))
        ck('own rules are used instead of ours', 'heron' in open(RULES).read() and 'How to work with me' not in open(RULES).read(), out)
        ck('own reminder is used instead of ours', py(os.path.join(inst, 'reminder.py'))[1].strip() == 'Remember the heron.')
        two = lambda p, wd: py(os.path.join(inst, 'ce.py'), 'hook', stdin=json.dumps(dict(hook_event_name=p, cwd=wd, prompt='walrus', source='other')))[1]
        two('SessionStart', inside)
        ck('a never_add folder is not added', json.load(open(os.path.join(inst, 'workspaces.json')))['workspaces'] == {})
        ck('own stop words are left out of the search', two('UserPromptSubmit', WORK).strip() == '')
        subprocess.run([sys.executable, '-c', 'import ce; ce.vault_set("demo", "%s", "", "", "")' % SECRET], cwd=inst, env=ENV, check=True)
        time.sleep(5)
        mine_files = ['vault.db', 'workspaces.json', 'rules/CLAUDE.local.md', 'rules/reminder.local.md', 'mirror/x/a.sh']
        read = lambda: [open(os.path.join(inst, f), 'rb').read() for f in mine_files]
        before = read()
        with open(os.path.join(src, 'ce.py'), 'a') as f:
            f.write('# new version\n')
        with open(os.path.join(src, 'rules', 'CLAUDE.md'), 'a') as f:
            f.write('- a new rule\n')
        git(src, 'commit', '-qam', 'two')
        r = git(inst, 'pull', '-q', '--ff-only')
        ck('update arrives', r.returncode == 0 and '# new version' in open(os.path.join(inst, 'ce.py'), encoding='utf-8').read(), r.stderr)
        ck('update leaves the user files alone', read() == before)
        rc, out = py(os.path.join(inst, 'install.py'))
        ck('installer runs again after an update', rc == 0 and 'heron' in open(RULES).read() and read()[:2] == before[:2], out)
        ck('old chats still found after the update', 'walrus' in py(os.path.join(inst, 'ce.py'), 'search', 'walrus')[1])
        ck('password still works after the update', '[vault-secret]' in py(os.path.join(inst, 'ce.py'), 'run', 'demo', '--', sys.executable, s)[1])
        ck('nothing private would be committed', git(inst, 'status', '--porcelain').stdout.strip() == '', git(inst, 'status', '--porcelain').stdout)
        page = put(os.path.join(T, 'web', 'node_modules', 'puppeteer-core', 'lib', 'puppeteer', 'cdp', 'Page.js'), 'x {\n        await page.#initialize();\n}\n')
        put(os.path.join(inst, 'workspaces.json'), json.dumps({'mouse_guard': [os.path.join(T, '*', 'node_modules', 'puppeteer-core')], 'workspaces': {}}))
        two('SessionStart', HOME)
        ck('mouse guard works when switched on', 'mouse-guard' in open(page).read())
        py(os.path.join(inst, 'install.py'), 'uninstall')
        ck('uninstall takes the mouse guard out', open(page).read() == 'x {\n        await page.#initialize();\n}\n')
    else:
        print('skip  update test: Git is not installed')
finally:
    time.sleep(3)                       # a background update may still hold a file
    shutil.rmtree(T, ignore_errors=True)
print('%d failed' % bad)
sys.exit(1 if bad else 0)
