"""Sets up the context engine for Claude Code on this PC, or takes it out again.

  python install.py                 first index, then hooks and rules; run it again after an update
  python install.py --no-rules      hooks only; your CLAUDE.md is not touched and no reminder is sent
  python install.py uninstall       takes the hooks and rules out; keeps your index and passwords

It adds to settings.json and CLAUDE.md in your Claude folder and keeps what is already there. A copy of each
file is saved beside it before the first change.
"""
import ctypes, glob, json, os, re, shutil, subprocess, sys, time

HOME = os.path.dirname(os.path.abspath(__file__))
CLAUDE = os.environ.get('CLAUDE_CONFIG_DIR') or os.path.join(os.path.expanduser('~'), '.claude')
SETTINGS = os.path.join(CLAUDE, 'settings.json')
RULES = os.path.join(CLAUDE, 'CLAUDE.md')
BEGIN, END = '<!-- context-engine rules: begin -->', '<!-- context-engine rules: end -->'
EVENTS = ('UserPromptSubmit', 'SessionStart', 'PreCompact', 'PreToolUse', 'Stop', 'SessionEnd')


def shell_path(p):
    """A path both Git Bash and PowerShell accept as a command: the short Windows name when it has spaces."""
    if ' ' in p:
        buf = ctypes.create_unicode_buffer(600)
        if ctypes.windll.kernel32.GetShortPathNameW(p, buf, 600):
            p = buf.value
    p = p.replace('\\', '/')
    if ' ' in p:
        sys.exit('This folder has spaces and Windows has no short name for it: %s\nMove it to a path without spaces.' % p)
    return p


PY, CE, REMIND = shell_path(sys.executable), shell_path(os.path.join(HOME, 'ce.py')), shell_path(os.path.join(HOME, 'reminder.py'))


def ours(hook):
    c = str(hook.get('command', '')).lower()
    return CE.lower() in c or REMIND.lower() in c


def read_settings():
    if not os.path.exists(SETTINGS):
        return {}
    try:
        d = json.load(open(SETTINGS, encoding='utf-8-sig'))
    except ValueError as e:
        sys.exit('%s is not valid JSON (%s). Nothing was changed.' % (SETTINGS, e))
    if not isinstance(d, dict) or not isinstance(d.get('hooks', {}), dict):
        sys.exit('%s has an unexpected shape. Nothing was changed.' % SETTINGS)
    return d


def save(path, text):
    path = os.path.realpath(path)                   # a linked settings file stays a link
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        old = open(path, encoding='utf-8-sig').read()
        if old == text:
            return
        shutil.copy2(path, '%s.bak-%s' % (path, time.strftime('%Y%m%d-%H%M%S')))
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
    os.replace(tmp, path)


def without_ours(d):
    hooks = d.get('hooks', {})
    for ev in list(hooks):
        groups = []
        for g in hooks[ev]:
            keep = [h for h in g.get('hooks', []) if not ours(h)]
            if keep:
                groups.append(dict(g, hooks=keep))
        if groups:
            hooks[ev] = groups
        else:
            del hooks[ev]
    if 'hooks' in d and not hooks:
        del d['hooks']
    return d


def strip_rules(text):
    return re.sub(r'\n*' + re.escape(BEGIN) + r'.*?' + re.escape(END) + r'\n*', '\n', text, flags=re.S)


def set_hooks(rules):
    d = without_ours(read_settings())
    for ev in EVENTS:
        hs = [{'type': 'command', 'command': '%s %s hook' % (PY, CE), 'timeout': 20}]
        if ev == 'UserPromptSubmit' and rules:
            hs.insert(0, {'type': 'command', 'command': '%s %s' % (PY, REMIND), 'timeout': 10})
        g = {'hooks': hs}
        if ev == 'PreToolUse':
            g = {'matcher': 'Bash|PowerShell', 'hooks': hs}
        d.setdefault('hooks', {}).setdefault(ev, []).append(g)
    save(SETTINGS, json.dumps(d, indent=2, ensure_ascii=False) + '\n')


def set_rules(on):
    old = open(RULES, encoding='utf-8-sig').read() if os.path.exists(RULES) else ''
    new = strip_rules(old) if BEGIN in old else old
    if on:
        own = os.path.join(HOME, 'rules', 'CLAUDE.local.md')       # your version, never touched by an update
        src = own if os.path.exists(own) else os.path.join(HOME, 'rules', 'CLAUDE.md')
        body = open(src, encoding='utf-8-sig').read().replace('{CE}', 'python ' + CE)
        new = (new.rstrip() + '\n\n' if new.strip() else '') + BEGIN + '\n' + body.strip() + '\n' + END + '\n'
    if new != old:
        save(RULES, new)


def check_python():
    """Claude is told to type "python ...", so that word must start a working Python."""
    try:
        ok = subprocess.run(['python', '-c', 'import sys, sqlite3; sqlite3.connect(":memory:").execute("create virtual table t using fts5(x)"); '
                             'print(sys.version_info >= (3, 10))'], capture_output=True, text=True, timeout=30).stdout.strip() == 'True'
    except (OSError, subprocess.SubprocessError):
        ok = False
    if not ok:
        sys.exit('Typing "python" does not start Python 3.10 or newer. Reinstall Python with "Add python.exe to PATH" ticked, '
                 'then try again. Nothing was changed.')


def main():
    a = sys.argv[1:]
    if sys.platform != 'win32':
        sys.exit('Windows only: the password vault uses Windows encryption.')
    if set(a) - {'uninstall', '--no-rules'}:
        sys.exit(__doc__)
    print('Claude Code folder: %s' % CLAUDE)
    if not os.path.isdir(CLAUDE):
        sys.exit('That folder does not exist. Start Claude Code once on this Windows account, then try again. If you moved the '
                 'folder, set CLAUDE_CONFIG_DIR for your Windows account first. Nothing was changed.')
    if 'uninstall' in a:
        d = read_settings()
        if d:
            save(SETTINGS, json.dumps(without_ours(d), indent=2, ensure_ascii=False) + '\n')
        set_rules(False)
        import mouse_guard
        for f, state in mouse_guard.apply(undo=True):       # only if you had switched it on
            print('mouse guard %s: %s' % (state, f))
        print('Hooks and rules are out. Your index and passwords are still in %s; delete that folder to remove them.' % HOME)
        return
    check_python()
    read_settings()                                 # stop here if the settings file is broken
    ws = os.path.join(HOME, 'workspaces.json')
    if not os.path.exists(ws):
        shutil.copyfile(os.path.join(HOME, 'workspaces.example.json'), ws)
    # The first index must read every past chat and must come before the hooks: a normal update starts with the
    # last 7 days and marks everything older as already read.
    chats = len(glob.glob(os.path.join(CLAUDE, 'projects', '**', '*.jsonl'), recursive=True))
    print('Reading %d past chat files and your notes. With a long history this can take a while...' % chats)
    import ce
    print(ce.reindex(all_files=True))
    rules = '--no-rules' not in a
    set_hooks(rules)
    set_rules(rules)
    print('Done. Start a new Claude Code session. To add a server password: passwords.cmd')


if __name__ == '__main__':
    main()
