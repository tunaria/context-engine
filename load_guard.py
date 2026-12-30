"""One heavy job at a time on this PC, for every agent.

why(cmd, cwd) returns the reason when a shell command would start a heavy job (whole test list, browser
test, load test, big build) while another one runs or the processor is already busy; else None.
What is running is read from Windows each time, so nothing can get stuck after a crash or a kill.
  python load_guard.py      show what counts as heavy right now
"""
import ctypes, os, re, time
from ctypes import wintypes as W

CPU_BUSY = 80            # percent of the whole processor
CLAIM = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'index', 'heavy.claim')
CLAIM_SECONDS = 15       # covers the moment between the check and the program showing up in Windows

PREFIX = re.compile(r'''^(?:\s+|[({]|(?:do|then|else|if|while|!|time|nohup|start|exec|call)\s+|nice\s+(?:-n\s*)?-?\d+\s+|nice\s+|'''
                    r'''timeout\s+(?:-\S+\s+)*\d+\w?\s+|[A-Za-z_]\w*=(?:"[^"]*"|'[^']*'|[^\s"']*)\s+)+''')
BUILD = re.compile(r'''^(?:\S*[\\/])?(?:msbuild(?:\.exe)?\b(?!.*[-/]version)|ninja(?:\.exe)?\b(?!.*\s-(?:n|t)\b)(?!.*--version)|'''
                   r'''cmake(?:\.exe)?\s.*--build\b|cargo\s+(?:build|test|bench)\b|dotnet\s+(?:build|test|publish)\b|'''
                   r'''docker(?:\.exe)?\s+(?:buildx\s+)?build\b|docker(?:\.exe)?[ -]compose\b.*\s(?:build\b|--build\b)|make\s+-j)''', re.I)
SUITE = re.compile(r'''^(?:\S*[\\/])?(?:(?:npm|pnpm|yarn)(?:\.cmd)?\s+(?:run\s+)?(?:test|e2e|gates)\b|'''
                   r'''npx\s+(?:playwright|jest|vitest|mocha)\b|pytest\b|python\S*\s+-m\s+pytest\b)''', re.I)
RUNNER = re.compile(r'''^["']?(?:\S*[\\/])?(node|bash|sh|bun|deno)(?:\.exe)?["']?\s+(.*)$''', re.I | re.S)
SHELL_C = re.compile(r'''^(?:\S*[\\/])?(?:bash|sh|cmd|powershell|pwsh)(?:\.exe)?["']?\s+(?:-\w+\s+)*(?:-l?c|//?c|-Command)\s+(["'])(.*)\1''', re.S | re.I)
FILE = re.compile(r'''(?:^|\s)["']?([^\s"']+\.(?:sh|js|cjs|mjs|ts))["']?(?=\s|$)''')
LISTS = re.compile(r'(?:run-gates|nightly)[\w-]*\.[cm]?js$|(?:^|/)(?:load|test/run)\.[cm]?js$', re.I)
BROWSER = re.compile(r'puppeteer|playwright|chrome\.cjs|chrome-launcher')
LAUNCH = re.compile(r'\.launch\(|launchBrowser\(')


def _path(p, cwd, env):
    p = re.sub(r'\$\{?(\w+)\}?', lambda m: env.get(m.group(1), m.group(0)), p.strip())
    m = re.match(r'^/([a-zA-Z])/(.*)$', p)
    if m:
        p = m.group(1) + ':/' + m.group(2)
    return p if os.path.isabs(p) else os.path.join(cwd or '.', p)


def _pieces(cmd):
    """Split on && || ; | & and new lines, but not inside quotes; here-document bodies are dropped."""
    cmd = re.sub(r'''<<-?\s*(["']?)(\w+)\1([^\n]*)\n.*?\n\s*\2(?=\n|$)''', r'\3', cmd, flags=re.S)
    out, cur, q = [], '', ''
    for i, c in enumerate(cmd):
        if q:
            cur += c
            if c == q and cmd[i - 1] != '\\':
                q = ''
        elif c in '"\'':
            q = c
            cur += c
        elif c in ';|\n' or (c == '&' and cmd[i - 1:i] != '>' and cmd[i + 1:i + 2] != '>'):
            out.append(cur)
            cur = ''
        else:
            cur += c
    return [p for p in out + [cur] if p.strip()]


def _script(path, cwd, depth):
    """Name of the heavy thing a script file is or starts, or None. A script runs in the caller's folder."""
    path = path.replace('\\', '/')
    if LISTS.search(path):
        return path.split('/')[-1]
    try:
        text = open(path, encoding='utf-8', errors='replace').read(400000)
    except OSError:
        return None
    if path.lower().endswith('.sh'):
        return heavy(text, cwd, depth + 1) if depth < 3 else None
    return path.split('/')[-1] if BROWSER.search(text) and LAUNCH.search(text) else None


def heavy(cmd, cwd, depth=0):
    """Short name of the heavy job this command starts on this PC, or None."""
    env = {}
    for piece in _pieces(cmd):
        for k, v in re.findall(r'''(?:^|\s)([A-Za-z_]\w*)=("[^"]*"|'[^']*'|[^\s"']+)''', piece):
            env[k] = v.strip('"\'')
        p = PREFIX.sub('', piece + ' ').strip()
        m = re.match(r'''(?:cd|pushd|Set-Location)\s+["']?([^"']+?)["']?$''', p, re.I)
        if m:
            cwd = _path(m.group(1), cwd, env)
            continue
        if re.search(r'''ce\.py["']?\s+\w''', p):
            continue                            # the engine itself, or a server job that does not run on this PC
        m = SHELL_C.match(p)
        if m:
            r = heavy(m.group(2), cwd, depth + 1) if depth < 3 else None
            if r:
                return r
            continue
        if BUILD.match(p) or SUITE.match(p):
            return ' '.join(p.split()[:4])[:70]
        m = RUNNER.match(p)
        rest = m.group(2) if m else p if re.match(r'''["']?[^\s"']+\.sh\b''', p) else ''
        if not rest or re.search(r'(?:^|\s)(?:--check|-n|--version|-e|-p)(?:\s|$)', rest.split('.js')[0].split('.sh')[0]):
            continue
        if re.search(r'(?:^|\s)--test(?:\s|$)', rest) and (re.search(r'[*]|\$\(', rest) or len(re.findall(r'\.test\.', rest)) != 1):
            return 'node --test (whole list)'
        m = FILE.search(re.split(r'\s\d?>', rest)[0])
        r = _script(_path(m.group(1), cwd, env), cwd, depth) if m else None
        if r:
            return r
    return None


# ---------------------------------------------------------------- what is running
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
ntd = ctypes.WinDLL('ntdll')


class PE(ctypes.Structure):
    _fields_ = [('size', W.DWORD), ('usage', W.DWORD), ('pid', W.DWORD), ('heap', ctypes.c_size_t), ('mod', W.DWORD),
                ('threads', W.DWORD), ('ppid', W.DWORD), ('pri', W.LONG), ('flags', W.DWORD), ('exe', W.WCHAR * 260)]


k32.OpenProcess.restype = W.HANDLE
k32.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
k32.CloseHandle.argtypes = [W.HANDLE]
k32.CreateToolhelp32Snapshot.restype = W.HANDLE
k32.CreateToolhelp32Snapshot.argtypes = [W.DWORD, W.DWORD]
k32.Process32FirstW.argtypes = k32.Process32NextW.argtypes = [W.HANDLE, ctypes.POINTER(PE)]
ntd.NtQueryInformationProcess.argtypes = [W.HANDLE, ctypes.c_int, ctypes.c_void_p, W.ULONG, ctypes.c_void_p]


def _cmdline(pid):
    h = k32.OpenProcess(0x1000, False, pid)
    if not h:
        return ''
    try:
        n = W.ULONG(0)
        ntd.NtQueryInformationProcess(h, 60, None, 0, ctypes.byref(n))
        if not n.value:
            return ''
        b = ctypes.create_string_buffer(n.value)
        if ntd.NtQueryInformationProcess(h, 60, b, n.value, ctypes.byref(n)):
            return ''
        return b.raw[16:16 + int.from_bytes(b.raw[0:2], 'little')].decode('utf-16-le', 'replace')
    finally:
        k32.CloseHandle(h)


def _is_heavy_process(exe, pid):
    if exe in ('cl.exe', 'link.exe', 'cargo.exe', 'rustc.exe', 'ninja.exe'):
        return exe + ' (a build)'
    if exe == 'msbuild.exe':                       # idle helpers stay behind after a build
        return None if 'nodemode' in _cmdline(pid).lower() else 'msbuild (a build)'
    if exe == 'chrome.exe':
        c = _cmdline(pid)
        return 'a hidden test browser' if '--headless' in c and '--type=' not in c else None
    if exe == 'node.exe':
        c = re.sub(r'^("[^"]*"|\S+)', 'node', _cmdline(pid))
        if re.search(r'npm-cli\.js"?\s+(?:run\s+)?(?:test|e2e)\b', c):
            return 'npm test'
        return heavy(c.replace('\\', '/'), '') if c else None
    return None


def running():
    """[(process id, name)] of the heavy jobs on this PC now."""
    snap, e, out = k32.CreateToolhelp32Snapshot(2, 0), PE(), []
    e.size = ctypes.sizeof(PE)
    ok = k32.Process32FirstW(snap, ctypes.byref(e))
    while ok:
        name = _is_heavy_process(e.exe.lower(), e.pid)
        if name:
            out.append((e.pid, name))
        ok = k32.Process32NextW(snap, ctypes.byref(e))
    k32.CloseHandle(snap)
    return out


def cpu(seconds=0.7):
    def t():
        a = [ctypes.c_ulonglong() for _ in range(3)]
        k32.GetSystemTimes(*[ctypes.byref(x) for x in a])
        return [x.value for x in a]
    a = t()
    time.sleep(seconds)
    b = t()
    total = (b[1] - a[1]) + (b[2] - a[2])
    return round(100 * (1 - (b[0] - a[0]) / total)) if total else 0


RULE = ("The user's rule: one heavy job at a time on this PC. Do not go around this with another tool, script or name, and do not "
        "stop other agents' programs. Do work that needs no test now, and try again later.")


def why(cmd, cwd):
    job = heavy(cmd, cwd)
    if not job:
        return None
    busy = running()
    if busy:
        return 'Not started: "%s" is a heavy job and another one is running: %s. %s' % (
            job, ', '.join('%s (process %d)' % (n, p) for p, n in busy[:3]), RULE)
    try:
        if time.time() - os.path.getmtime(CLAIM) < CLAIM_SECONDS:
            return 'Not started: another heavy job was started a few seconds ago. ' + RULE
    except OSError:
        pass
    load = cpu()
    if load >= CPU_BUSY:
        return 'Not started: "%s" is a heavy job and the processor is already %d%% busy. %s' % (job, load, RULE)
    try:                                         # two agents at the same moment: only one can create the claim
        if os.path.exists(CLAIM) and time.time() - os.path.getmtime(CLAIM) >= CLAIM_SECONDS:
            os.remove(CLAIM)
        os.close(os.open(CLAIM, os.O_CREAT | os.O_EXCL))
    except OSError:
        return 'Not started: another heavy job is starting right now. ' + RULE
    return None


if __name__ == '__main__':
    t = time.time()
    for p, n in running():
        print(p, n)
    print('%.1f s to look; processor %d%% busy' % (time.time() - t, cpu()))
