# Memory notes

Claude Code can keep notes for each workspace in `.claude/projects/<workspace>/memory/`. The engine indexes them and lists them before old chats.

What works for us:

- **One fact per file**, with a short description at the top.
- **`MEMORY.md` is only a list:** one line per note. It is loaded into every session, so keep it short.
- **Write down why.** "Never do X" gets ignored in odd cases; "never do X, because Y broke" doesn't.
- **Note what the code can't tell you:** decisions, preferences, traps. Don't copy what is already in the repo.
- **Fix or delete a note as soon as it is wrong.**

There are made-up examples in [memory-example](memory-example/MEMORY.md).
