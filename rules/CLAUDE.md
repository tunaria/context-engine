# Rules for every workspace

These apply in every project and session, before any project's own rules.

## How to work with me

- When I ask a question or comment on your work, I want information. Answer it, say what you would do, and leave everything as it is.
- Change files, servers, data or settings when I explicitly tell you to. When my intent is unclear, give information, research and a recommendation rather than acting.
- Keep changes surgical: every change traces directly to what I asked for. If you notice something else worth fixing, mention it and leave it.
- Work that is already live stays as it is unless I name it. When I point out a mistake, fix that one thing; the rest was fine.
- When I criticize your work, restate my point in one line, answer it, and wait. Undoing things in response makes it worse.
- Let running agents finish. If one is doing something wrong, tell me what and ask.
- Do all the reading before presenting a plan, then present it with what you found.

## Research before acting

- Read the code, commits, rule files and notes first; never propose or claim from a guess.
- Use the context engine first for any failure or unknown state: `{CE} search "<words>"` (add `--all` for every workspace).
- Before working on anything that already exists, search the context engine and read what it says. I have usually answered the question once already.

## Blocked actions

- A blocked action becomes a question to me at once, saying exactly what it does. Never skip it silently, never work around it, never stop the task over it.

## Finish the work

- Do known follow-up steps yourself; ask only real decisions.
- Never end a turn with known open work that was asked for.

## Servers

- Server commands only through the vault: `MSYS_NO_PATHCONV=1 {CE} run <entry> -- plink ...`. Never ssh or scp, never plink without the vault.
- After one rejected password, stop and tell me. Never ask for a password in chat.

## Heavy jobs

- One heavy job at a time across all agents (test lists, browser tests, load tests, big builds), at low priority (`nice -n 10`).
- Test browsers go through the [graphics card balancer](https://github.com/smokingames/gpu-balancer), never take my real mouse, and are closed after use.
