# Context engine for Claude Code

A local memory for Claude Code on Windows. It indexes your past chats, notes and code names, and puts the relevant parts in front of Claude with every message. It also keeps server passwords in an encrypted vault, so they never have to be typed into a chat.

It is Python and SQLite with no extra packages. There is no AI model, no database server and no account. The index and vault stay on your PC; the search results become part of your Claude conversation, like anything else Claude reads.

## What you need

- Windows 10 or 11
- Python 3.10 or newer, on your PATH as `python`
- Claude Code for Windows, started at least once. Claude Code inside WSL is not supported, because its folder is on the Linux side
- Optional: Git, for repo status and for indexing branches
- Optional: [PuTTY](https://www.chiark.greenend.org.uk/~sgtatham/putty/) (`plink`, `pscp`), for server commands

## Install

Put this folder somewhere permanent, on a path without spaces, then run:

```
python install.py
```

The installer finds your `.claude` folder by itself (`C:\Users\<you>\.claude`) and shows it first. If you moved that folder, set `CLAUDE_CONFIG_DIR` for your Windows account before installing.

It reads all your past Claude Code chats, then adds the hooks to `settings.json` and the rules to `CLAUDE.md` in that folder. It keeps what is already in both files and saves a copy of each first. Start a new Claude Code session afterwards.

- **Hooks only, without our rules:** `python install.py --no-rules`
- **Take it out again:** `python install.py uninstall`

The rules are how we like to work. Read [rules/CLAUDE.md](rules/CLAUDE.md) and [rules/reminder.md](rules/reminder.md), and decide what suits you before installing.

To use your own version, copy a file and edit the copy: `rules/CLAUDE.local.md` and `rules/reminder.local.md` are used instead of ours when they exist.

## Update

```
git pull
python install.py
```

Your index, passwords, `workspaces.json`, server copies and `.local.md` rules are not part of the repo, so an update leaves them alone. If you installed with `--no-rules`, use it again here. If you downloaded a ZIP instead of using Git, copy the new files over the old ones; don't delete the folder first.

To move the folder, uninstall first, move it, then install again. The hooks point at its full path.

## What the hooks do

| When | What happens |
|---|---|
| A session starts | Claude gets a short summary: recent repos, your last messages, workspace notes. The index updates in the background |
| You send a message | The short rules are repeated, and your message is searched against everything indexed for this workspace |
| Before a shell command | Server logins outside the vault are refused. So is a second heavy job while one is running |
| Before a compaction | Claude is told what the summary must keep |
| Claude finishes a reply | Running background jobs are noted, and the index updates (at most every 3 minutes) |
| A session ends | The index updates |

## Commands

```
python ce.py search "words"            search this workspace
python ce.py search "words" --all      search every workspace
python ce.py brief                     the summary Claude gets at session start
python ce.py web                       local page to add server passwords (or open passwords.cmd)
python ce.py run NAME -- plink ...     run a server command with a stored password
python ce.py vault list                stored entries, without the passwords
python load_guard.py                   heavy jobs running now
```

## Know this before you use it

- **Your chats are stored a second time.** The index in `index/ce.db` holds them as readable text. Known password and key formats are removed first, but no filter catches everything. A chat you delete stays in the index: `ce.py prune` counts those, `ce.py prune --yes` removes them. Keep the folder private.
- **The vault prevents accidents. It is not a wall.** Passwords are encrypted for your Windows account, and no command prints them. Any program running as you, Claude included, could still get at them. A password is also visible to your other programs while a `plink` command runs.
- **The command guard is a safety net.** It reads the text of a command, so it can miss an unusual one, or refuse a harmless one that only mentions `plink`.
- **Never upload** `vault.db`, `index/`, `mirror/` or `workspaces.json`. The included `.gitignore` leaves them out.

## More

- [How it works](docs/how-it-works.md)
- [Workspaces, branches and server folders](docs/workspaces.md)
- [Memory notes](docs/memory.md)

## Tests

```
python tests/test_guard.py
python tests/test_load_guard.py
python tests/test_index.py
python tests/test_install.py
```

The install test uses a temporary folder and a made-up password. It does not touch your real settings.

MIT license.
