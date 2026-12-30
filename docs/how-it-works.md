# How it works

## Files

| File | Job |
|---|---|
| `ce.py` | Index, search, session summary, vault, server login guard, hook entry point |
| `ce_web.py` | The password page. Answers on 127.0.0.1 only, closes after 15 idle minutes |
| `load_guard.py` | Allows one heavy job at a time |
| `mouse_guard.py` | Keeps hidden test browsers off your real mouse. Off by default |
| `reminder.py` | Repeats `rules/reminder.md` with each message |
| `install.py` | Adds or removes the hooks and rules |

Created on your PC and never committed: `index/` (search index), `vault.db` (passwords), `workspaces.json` (your folders), `mirror/` (copies of server folders), `rules/*.local.md` (your own rules).

## The index

One SQLite database with full-text search (FTS5). It holds:

- **Chats:** your messages, Claude's replies, commands, and the first 1,500 characters of each command's output. They come from the transcripts Claude Code already saves in `.claude/projects`.
- **Memory notes:** complete.
- **Documents** (`.md`, `.txt`) in your workspaces: complete.
- **Code:** only names, such as functions, classes and tables, with their line numbers. A result says where something is; Claude then opens the file.

Workspace files with names like `.env`, `*.key` or `*password*` are skipped. Everything else passes a filter that removes stored vault passwords and known key formats.

Updates run at idle priority and read only what is new: chats at most every 3 minutes while you work, folders at most every 15. Only one update runs at a time.

## Search

- A search you type must match every word. The automatic search of your message matches any word, best match first.
- Results come from the current workspace unless you add `--all`.
- Documents, code and notes are listed before old chats, so years of chat never bury them.
- Identical files are shown once.
- "Changed since indexed" means the file is newer than the index, so Claude should read the file.

## The vault

`python ce.py web` opens a local page where you save a password with its host, allowed ports and user. It is encrypted with Windows' own per-user encryption (DPAPI).

```
python ce.py run server -- plink -ssh -P 22 deploy@192.0.2.10 "uptime"
```

- The password is added for you and removed from the output.
- The command must log in to the host saved with the entry, on an allowed port. Without `-P` the port counts as 22.
- One rejected login locks the entry, so an agent can't keep trying and get you banned. Only you can unlock it, on the page.
- A script can be run instead of `plink` if it reads the password from the `CE_SECRET` environment variable.

- **First login to a server:** it is refused until the server's key is known. Add `-hostkey SHA256:...` with the key from your server, or log in once by hand with PuTTY and accept it.
- **Which user:** use an account with only the rights the job needs, not `root`.

In Git Bash, put `MSYS_NO_PATHCONV=1` in front so server paths aren't changed.

## The guards

**Server login guard.** Before each shell command, it refuses `plink`, `pscp` or `psftp` outside `ce.py run`, `ssh` or `scp` to a vault host, and scripts that do either.

**Heavy job guard.** Test suites, browser scripts, load tests and big builds count as heavy. One is refused while another runs, within 15 seconds of another starting, or when the processor is 80% busy or more. It reads the running programs from Windows each time, so a crash can't leave it stuck. Switch it off with `"load_guard": false` in `workspaces.json`.

**Mouse guard.** A hidden Chrome can still trap your real mouse when a page asks for pointer lock. This adds a few lines to `puppeteer-core` in the folders you list. It stays off until you list one. To take the lines out again, run `python mouse_guard.py undo` before you empty the list, or uninstall.

If a guard itself fails, it is noted in `hook-errors.log` and your command runs.
