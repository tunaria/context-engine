"""Keeps test browsers off the user's real mouse. OFF by default: it edits a library inside your projects.

A hidden test Chrome on Windows still traps the REAL cursor when a game page asks for pointer lock.
This adds a few lines to every puppeteer-core folder named in "mouse_guard" in workspaces.json, for example
  "mouse_guard": ["C:/code/*/node_modules/puppeteer-core"]
When the browser is
headless or its window is off screen, the page is told it has the lock (same events, same
document.pointerLockElement) and Windows is never asked. A visible browser is left alone: Chrome itself
only locks while its window has focus. The clicks and moves a test sends are simulated and unaffected.

Run by ce.py at every session start, so a reinstall of the library is patched again. By hand:
  python mouse_guard.py          patch what needs it, print the state
  python mouse_guard.py undo     take the lines out again
"""
import glob, json, os, sys

CONFIG = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'workspaces.json')
MARK = '/* mouse-guard 1 */'
ANCHOR = '        await page.#initialize();\n'
CALL = ANCHOR + '        if (mouseGuardHidden(page)) await page.evaluateOnNewDocument(mouseGuardPage).catch(() => { }); ' + MARK + '\n'
TAIL = '\n' + MARK + r'''
function mouseGuardHidden(page) {
    if (typeof process === 'undefined' || process.platform !== 'win32') return false;
    const args = page.browser().process()?.spawnargs;
    if (!args) return true; // connected to a browser it did not start: never risk the real mouse
    if (args.some(a => /^--headless(=|$)/.test(a))) return true;
    const at = args.map(a => /^--window-position=(-?\d+),(-?\d+)/.exec(a)).find(Boolean);
    return !!at && (Math.min(+at[1], +at[2]) <= -2000 || Math.max(+at[1], +at[2]) >= 10000);
}
function mouseGuardPage() {
    let held = null;
    const tell = () => setTimeout(() => document.dispatchEvent(new Event('pointerlockchange', { bubbles: true })), 0);
    Element.prototype.requestPointerLock = function () { held = this; tell(); return Promise.resolve(); };
    Document.prototype.exitPointerLock = function () { if (held) { held = null; tell(); } };
    Object.defineProperty(Document.prototype, 'pointerLockElement', { configurable: true, get() { return held && held.isConnected ? held : null; } });
}
'''


def roots():
    try:
        return json.load(open(CONFIG, encoding='utf-8-sig')).get('mouse_guard') or []
    except (OSError, ValueError):
        return []


def installs():
    seen = set()
    for pat in roots():
        for d in glob.glob(pat):
            f = os.path.realpath(os.path.join(d, 'lib/puppeteer/cdp/Page.js'))
            if f.lower() not in seen and os.path.isfile(f):
                seen.add(f.lower())
                yield f


def apply(undo=False):
    out = []
    for f in installs():
        t = open(f, encoding='utf-8', newline='').read()
        new = t.replace(CALL, ANCHOR).replace(TAIL, '')
        if not undo:
            if new.count(ANCHOR) != 1 or MARK in new:
                out.append((f, 'NOT PATCHED: this version of the library looks different'))
                continue
            new = new.replace(ANCHOR, CALL) + TAIL
        if new != t:
            tmp = f + '.mg%d' % os.getpid()
            open(tmp, 'w', encoding='utf-8', newline='').write(new)
            os.replace(tmp, f)
        out.append((f, ('undone' if undo else 'patched') if new != t else 'already right'))
    return out


if __name__ == '__main__':
    for f, s in apply('undo' in sys.argv[1:]):
        print(s, f)
